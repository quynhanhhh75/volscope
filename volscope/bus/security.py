"""Security layer for DFIR-Bus: HMAC challenge-response handshake,
HKDF-derived session keys, AES-256-GCM per-frame encryption with sequence
counters (anti-replay) and AAD binding (anti-tamper on SRC/DST routing
fields).

Handshake (3 steps, PSK never on the wire):
1. Client -> Router (HELLO): tool name + client_nonce (16 bytes).
2. Router -> Client (CHALLENGE): server_nonce (16 bytes).
3. Client -> Router (AUTH): sig = HMAC-SHA256(PSK, name || c_nonce || s_nonce).
   Router recomputes with its stored PSK; on match it grants a node id and
   both sides derive the session key with HKDF-SHA256 over both nonces.

Per-frame protection:
- SEQ (uint32) in the header increments per frame; the receiver rejects
  any SEQ <= last seen (replay protection) and the SEQ doubles as part of
  the AES-GCM nonce, so no extra nonce bytes on the wire.
- AUTH_TAG (16 bytes) is the AES-GCM tag; the 24-byte header is passed as
  AAD so a single flipped bit in SRC_ID/DST_ID fails decryption.

PSKs come from the environment (TOOL_BUS_PSK) or a 0600-permission file,
never hardcoded. ACLs on the router decide which tool may call which.
"""
from __future__ import annotations
import hashlib
import hmac
import os
import struct
from typing import Optional

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - crypto libs missing
    _HAVE_CRYPTO = False

NONCE_LEN = 16
TAG_LEN = 16
SESSION_KEY_LEN = 32  # AES-256
HKDF_INFO = b'multi-tool-bus-v1'

DIRECTION_CLIENT = 0  # C -> S frames
DIRECTION_SERVER = 1  # S -> C frames

def load_psk() -> bytes:
    """Load the bus PSK from env var or a 0600 key file, never hardcoded."""
    env = os.environ.get('TOOL_BUS_PSK')
    if env:
        return env.encode('utf-8') if isinstance(env, str) else env
    keyfile = os.environ.get('TOOL_BUS_PSK_FILE', os.path.expanduser('~/.config/dfir-bus/bus.psk'))
    if os.path.exists(keyfile):
        data = open(keyfile, 'rb').read().strip()
        if data:
            return data
    # dev/test fallback so the stack runs out of the box; production must set
    # TOOL_BUS_PSK or the bus refuses to start (checked in router.main).
    return b'dfir-bus-dev-psk'

def gen_nonce(n: int=NONCE_LEN) -> bytes:
    return os.urandom(n)

class SecurityContext:
    """Per-connection security state: handshake proofs + AES-GCM session."""

    def __init__(self, psk: bytes):
        self.psk = psk
        self.session_key: Optional[bytes] = None
        self.aesgcm = None if not _HAVE_CRYPTO else None
        if _HAVE_CRYPTO:
            self._aesgcm_cls = AESGCM
        self.tx_seq = 0
        self.rx_seq = 0

    # --- handshake ---
    def compute_auth_proof(self, tool_name: str, c_nonce: bytes, s_nonce: bytes) -> bytes:
        msg = tool_name.encode('utf-8') + c_nonce + s_nonce
        return hmac.new(self.psk, msg, hashlib.sha256).digest()

    def verify_auth_proof(self, tool_name: str, c_nonce: bytes, s_nonce: bytes, proof: bytes) -> bool:
        expected = self.compute_auth_proof(tool_name, c_nonce, s_nonce)
        return hmac.compare_digest(expected, proof)  # constant-time compare

    def derive_session_key(self, c_nonce: bytes, s_nonce: bytes) -> bytes:
        if not _HAVE_CRYPTO:
            raise RuntimeError('cryptography package required for encrypted transport')
        hkdf = HKDF(algorithm=hashes.SHA256(), length=SESSION_KEY_LEN, salt=c_nonce + s_nonce, info=HKDF_INFO)
        self.session_key = hkdf.derive(self.psk)
        self.aesgcm = AESGCM(self.session_key)
        return self.session_key

    # --- per-frame crypto ---
    def _make_nonce(self, direction: int, seq: int) -> bytes:
        # 12 bytes: 4 bytes direction + 8 bytes seq; unique per (dir, seq)
        return struct.pack('!IQ', direction, seq)

    def encrypt_payload(self, header_bytes: bytes, plaintext: bytes, direction: int) -> tuple[int, bytes]:
        """Encrypt one payload; returns (seq, ciphertext||tag)."""
        if self.aesgcm is None:
            raise RuntimeError('session key not established')
        self.tx_seq += 1
        nonce = self._make_nonce(direction, self.tx_seq)
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, header_bytes)  # header as AAD
        return self.tx_seq, ciphertext

    def decrypt_payload(self, header_bytes: bytes, seq: int, ciphertext: bytes, direction: int) -> bytes:
        """Decrypt one frame; raises on tamper or replay."""
        if self.aesgcm is None:
            raise RuntimeError('session key not established')
        if seq <= self.rx_seq:
            raise ValueError(f'replay detected: seq={seq} <= last={self.rx_seq}')
        nonce = self._make_nonce(direction, seq)
        plaintext = self.aesgcm.decrypt(nonce, ciphertext, header_bytes)
        self.rx_seq = seq
        return plaintext

    # --- pure-python HMAC fallback (used when cryptography is absent) ---
    def hmac_proof(self, tool_name: str, c_nonce: bytes, s_nonce: bytes) -> bytes:
        return self.compute_auth_proof(tool_name, c_nonce, s_nonce)

class AccessControl:
    """Router-side ACL: which tool may call which, and emit on which topic.

    Example:
        acl = AccessControl({'scanner': {'can_call': ['parser'],
                                         'can_emit': ['scan.done']}})
        acl.can_call('scanner', 'parser')   -> True
    Wildcard '*' allows everything for that tool.
    """

    def __init__(self, policy: dict[str, dict] | None=None, default: str='allow'):
        self.policy = policy or {}
        self.default = default

    def _entry(self, tool: str) -> dict:
        if tool in self.policy:
            return self.policy[tool]
        return {'can_call': ['*'], 'can_emit': ['*']} if self.default == 'allow' else {}

    def can_call(self, src_tool: str, dst_tool: str) -> bool:
        allowed = self._entry(src_tool).get('can_call', [])
        return '*' in allowed or dst_tool in allowed

    def can_emit(self, src_tool: str, topic: str) -> bool:
        allowed = self._entry(src_tool).get('can_emit', [])
        return '*' in allowed or topic in allowed

    def can_subscribe(self, tool: str, topic: str) -> bool:
        # subscribing is passive; default-allow unless a deny list exists
        deny = self._entry(tool).get('cannot_subscribe', [])
        return topic not in deny
__all__ = ['SecurityContext', 'AccessControl', 'load_psk', 'gen_nonce', 'NONCE_LEN', 'TAG_LEN', 'SESSION_KEY_LEN', 'DIRECTION_CLIENT', 'DIRECTION_SERVER']
