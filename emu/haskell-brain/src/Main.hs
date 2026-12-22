-- VolScope emu-brain: analyses the Rust emu-core instruction trace.
-- Reads {"trace": [...]} JSON from stdin, where each step is
--   {"stepAddr":N,"stepKind":"exec"|"write"|"unknown_opcode","stepArg":"..."}
-- and reports decryption loops (same addr executed many times),
-- self-modifying code (addr both executed and written), and API-call sites.
module Main (main) where

import Data.Char (isDigit, toLower)
import Data.List (isInfixOf, isPrefixOf, sort, stripPrefix)
import qualified Data.Map.Strict as M
import Text.Printf (printf)

type Addr = Integer

data TraceStep = TraceStep
  { stepAddr :: !Addr
  , stepKind :: !String
  , stepArg  :: !String
  } deriving (Show, Eq)

-- Minimal JSON field extraction for the flat trace objects we emit:
-- {"stepAddr":123,"stepKind":"exec","stepArg":"xor rdx rcx"}
extractField :: String -> String -> Maybe String
extractField json key =
  let needle = "\"" ++ key ++ "\":"
  in case findAfter needle json of
       Nothing -> Nothing
       Just rest -> Just (takeValue rest)
  where
    -- find the first occurrence of needle, skip spaces after it
    findAfter n s = go s
      where
        go rest = case stripPrefix n rest of
          Just r -> Just (dropWhile (== ' ') r)
          Nothing -> case rest of
            (_:more) -> go more
            [] -> Nothing
    takeValue r = case r of
      ('"':rest) -> takeWhile (/= '"') rest
      _ -> takeWhile (\c -> isDigit c || c == '-') r

parseStep :: String -> TraceStep
parseStep json =
  TraceStep
    { stepAddr = maybe 0 read (extractField json "stepAddr")
    , stepKind = maybe "" id (extractField json "stepKind")
    , stepArg  = maybe "" id (extractField json "stepArg")
    }

-- Split the raw input into per-step fragments. Each step object in the
-- trace contains the marker "stepAddr"; the fragment for one step runs
-- from its marker up to the next marker (or the closing brace).
parseSteps :: String -> [TraceStep]
parseSteps raw = map parseStep (stepFragments raw)

stepFragments :: String -> [String]
stepFragments s = go s False
  where
    marker = "\"stepAddr\""
    go rest inStep
      | null rest = []
      | otherwise = case stripPrefix marker rest of
          Just r ->
            -- found a step marker: collect until the next marker or '}'
            let (frag, next) = spanUntilNext r
            in (marker ++ frag) : go next True
          Nothing -> go (drop 1 rest) inStep
    spanUntilNext r = collect r ""
      where
        collect t acc
          | null t = (acc, "")
          | marker `isPrefixOf` t = (acc, t)
          | otherwise = case t of
              ('}':more) -> (acc ++ "}", more)
              (c:more)   -> collect more (acc ++ [c])

detectDecryptionLoop :: [TraceStep] -> [(Addr, Int)]
detectDecryptionLoop steps =
  let execs = [stepAddr s | s <- steps, stepKind s == "exec"]
      hist = M.fromListWith (+) [(a, 1) | a <- execs]
  in [(a, c) | (a, c) <- M.toList hist, c >= 32]

detectSelfModifying :: [TraceStep] -> [Addr]
detectSelfModifying steps =
  let execs  = sort [stepAddr s | s <- steps, stepKind s == "exec"]
      writes = sort [stepAddr s | s <- steps, stepKind s == "write"]
  in [a | a <- execs, a `elem` writes]

apiNames :: [String]
apiNames = ["virtualalloc", "virtualprotect", "loadlibrary", "getprocaddress", "rtldecompress"]

detectApiCalls :: [TraceStep] -> [(Addr, String)]
detectApiCalls steps =
  [ (stepAddr s, unwords (drop 1 ws))
  | s <- steps, stepKind s == "exec"
  , let ws = words (stepArg s), not (null ws)
  , let callee = unwords (drop 1 ws)
  , any (`isPrefixOf` map toLower callee) apiNames ]

report :: [TraceStep] -> String
report steps =
  unlines $
    [ "== VolScope emu analysis =="
    , printf "steps: %d (exec: %d, write: %d)"
        (length steps)
        (length [s | s <- steps, stepKind s == "exec"])
        (length [s | s <- steps, stepKind s == "write"])
    , "decryption-loop candidates:" ]
      ++ [ printf "  0x%x (%d hits)" a c | (a, c) <- detectDecryptionLoop steps ]
      ++ [ "self-modifying code:" ]
      ++ [ printf "  0x%x" a | a <- detectSelfModifying steps ]
      ++ [ "api-call sites:" ]
      ++ [ printf "  0x%x %s" a w | (a, w) <- detectApiCalls steps ]
      ++ [ "conclusion: "
           ++ (if not (null (detectDecryptionLoop steps)) || not (null (detectSelfModifying steps))
                 then "packed/encrypted shellcode behaviour detected"
                 else "no packer loop signature in this trace") ]

main :: IO ()
main = do
  raw <- getContents
  let steps = parseSteps raw
  putStr (report steps)
