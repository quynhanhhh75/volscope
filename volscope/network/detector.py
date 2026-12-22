from __future__ import annotations
import logging
import math
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from volscope.network.pcap_parser import PurePcapParser
from volscope.network.streams import StreamReassembler, HttpCarver, FlowKey
logger = logging.getLogger('volscope.network.detector')
COMMON_DNS_TLD_RE = re.compile('^[a-z0-9-]+(\\.[a-z0-9-]+)*\\.[a-z]{2,}$', re.IGNORECASE)

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n * math.log2(c / n) for c in freq.values()))

@dataclass
class BeaconFinding:
    src_ip: str
    dst_ip: str
    dst_port: int
    packets: int
    mean_interval: float
    stddev_interval: float
    jitter_ratio: float
    severity: str
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'src': self.src_ip, 'dst': f'{self.dst_ip}:{self.dst_port}', 'packets': self.packets, 'mean_interval_sec': round(self.mean_interval, 3), 'stddev_sec': round(self.stddev_interval, 3), 'jitter_ratio': round(self.jitter_ratio, 3), 'severity': self.severity, 'mitre': self.mitre}

@dataclass
class DnsFinding:
    domain: str
    entropy: float
    query_count: int
    unique_src: int
    severity: str
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {'domain': self.domain, 'entropy': round(self.entropy, 2), 'queries': self.query_count, 'unique_sources': self.unique_src, 'severity': self.severity, 'mitre': self.mitre}

class NetworkDetector:
    BEACON_MIN_PACKETS = 8
    BEACON_JITTER_MAX = 1.6
    DNS_ENTROPY_THRESHOLD = 3.8
    DNS_MIN_LABEL_LEN = 24

    def analyze(self, pcap_path: str, max_packets: int=0) -> dict:
        parser = PurePcapParser(pcap_path, max_packets=max_packets)
        info = parser.open_info()
        flow_times: dict[tuple, list[float]] = defaultdict(list)
        dns_queries: dict[str, dict] = defaultdict(lambda: {'srcs': set(), 'count': 0})
        dns_query_domains: list[str] = []
        conn_pairs: set[tuple] = set()
        for pkt in parser.iter_packets():
            layers = parser.decode_packet_layers(pkt)
            ts = layers['ts']
            ip = layers.get('ip')
            if not ip:
                continue
            if 'tcp' in layers:
                key = (ip['src'], layers['tcp']['sport'], ip['dst'], layers['tcp']['dport'])
                flow_times[key].append(ts)
            elif 'udp' in layers:
                key = (ip['src'], layers['udp']['sport'], ip['dst'], layers['udp']['dport'])
                flow_times[key].append(ts)
                dport = layers['udp']['dport']
                sport = layers['udp']['sport']
                payload = layers.get('payload', b'')
                if 53 in (dport, sport) and payload:
                    self._parse_dns(payload, ip['src'], dns_queries, dns_query_domains)
        beacons = self._detect_beacons(flow_times)
        dns_findings = self._detect_dns_anomalies(dns_queries)
        return {'pcap_info': info, 'beacons': [b.to_dict() for b in beacons], 'dns_anomalies': [d.to_dict() for d in dns_findings], 'unique_domain_count': len(dns_queries)}

    def _parse_dns(self, payload: bytes, src: str, dns_queries: dict, domain_list: list) -> None:
        try:
            qdcount = int.from_bytes(payload[4:6], 'big')
        except Exception:
            return
        pos = 12
        for _ in range(min(qdcount, 8)):
            labels = []
            while pos < len(payload):
                ln = payload[pos]
                if ln == 0:
                    pos += 1
                    break
                if ln & 192:
                    break
                pos += 1
                if pos + ln > len(payload):
                    return
                labels.append(payload[pos:pos + ln].decode('latin-1', errors='replace'))
                pos += ln
            if labels:
                domain = '.'.join(labels)
                if len(domain) > 3:
                    dns_queries[domain]['count'] += 1
                    dns_queries[domain]['srcs'].add(src)
                    domain_list.append(domain)
            if pos >= len(payload):
                break

    def _detect_beacons(self, flow_times: dict) -> list[BeaconFinding]:
        findings = []
        for (src, sport, dst, dport), times in flow_times.items():
            if len(times) < self.BEACON_MIN_PACKETS:
                continue
            times = sorted(times)
            intervals = [times[i + 1] - times[i] for i in range(len(times) - 1)]
            intervals = [i for i in intervals if i > 0.001]
            if len(intervals) < self.BEACON_MIN_PACKETS - 1:
                continue
            mean = statistics.mean(intervals)
            if mean < 0.5 or mean > 86400:
                continue
            stddev = statistics.stdev(intervals) if len(intervals) > 1 else 0.0
            jitter = stddev / mean if mean else 0.0
            if jitter <= self.BEACON_JITTER_MAX:
                severity = 'critical' if jitter < 0.25 else 'high' if jitter < 0.6 else 'medium'
                findings.append(BeaconFinding(src_ip=src, dst_ip=dst, dst_port=dport, packets=len(times), mean_interval=mean, stddev_interval=stddev, jitter_ratio=jitter, severity=severity, mitre=['T1071.001']))
        findings.sort(key=lambda b: ('critical', 'high', 'medium').index(b.severity))
        return findings[:20]

    def _detect_dns_anomalies(self, dns_queries: dict) -> list[DnsFinding]:
        findings = []
        for domain, meta in dns_queries.items():
            labels = domain.split('.')
            score_label = max(labels, key=lambda l: len(l))
            ent = shannon_entropy(score_label)
            if ent >= self.DNS_ENTROPY_THRESHOLD and len(score_label) >= self.DNS_MIN_LABEL_LEN:
                findings.append(DnsFinding(domain=domain, entropy=ent, query_count=meta['count'], unique_src=len(meta['srcs']), severity='high', mitre=['T1071.004', 'T1568.002']))
            elif ent >= 4.2 and self._looks_dga(domain):
                findings.append(DnsFinding(domain=domain, entropy=ent, query_count=meta['count'], unique_src=len(meta['srcs']), severity='medium', mitre=['T1568.002']))
        findings.sort(key=lambda d: -d.entropy)
        return findings[:20]

    @staticmethod
    def _looks_dga(domain: str) -> bool:
        labels = domain.split('.')
        base = labels[0] if labels else ''
        digits = sum((c.isdigit() for c in base))
        if len(base) >= 16 and digits <= 3:
            return True
        if re.search('(bx|xn-)[a-z0-9]{12,}', base):
            return True
        return False

    def full_report(self, pcap_path: str) -> dict:
        parser = PurePcapParser(pcap_path)
        reassembler = StreamReassembler()
        flows = reassembler.build(parser)
        carver = HttpCarver()
        http_stats = carver.process(flows)
        net = self.analyze(pcap_path)
        net['http'] = http_stats
        net['http_transactions'] = [{'method': t.method or ('RESP' if t.status else ''), 'uri': t.uri or '', 'host': t.host, 'status': t.status, 'user_agent': t.user_agent[:80], 'content_type': t.content_type, 'flow': t.flow_label} for t in carver.transactions[:100]]
        net['alerts'] = carver.alerts
        net['flows'] = reassembler.stats()
        return net

def correlate_network(dump_parser, pcap_path: str, engine=None) -> dict:
    result: dict = {'pcap': pcap_path, 'correlations': [], 'beacons': [], 'note': ''}
    detector = NetworkDetector()
    net = detector.analyze(pcap_path)
    result['beacons'] = net['beacons']
    c2_candidates = {b['dst'].split(':')[0] for b in net['beacons']}
    sockets = []
    try:
        from volscope.plugins.windows import WindowsNetScanPlugin
    except Exception:
        WindowsNetScanPlugin = None
    if WindowsNetScanPlugin is not None and dump_parser is not None:
        pr = WindowsNetScanPlugin(dump_parser, None).run()
        for row in pr.rows:
            sockets.append({'foreign_ip': row[4] if len(row) > 4 else '', 'foreign_port': row[5] if len(row) > 5 else '', 'pid': row[7] if len(row) > 7 else 0})
    for s in sockets:
        if s['foreign_ip'] in c2_candidates:
            result['correlations'].append({'pid': s['pid'], 'remote': f"{s['foreign_ip']}:{s['foreign_port']}", 'verdict': 'PID in RAM is talking to an endpoint with a C2 beacon rhythm'})
    if not result['correlations']:
        result['note'] = 'No PID in RAM matches the beacon endpoints seen in the PCAP'
    return result
__all__ = ['NetworkDetector', 'BeaconFinding', 'DnsFinding', 'shannon_entropy', 'correlate_network']
