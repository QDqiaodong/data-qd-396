# Live telemetry record framing

A trusted local TCP ingest service extracts device records from fragmented byte streams. Each request is one JSON line. Send `{"op":"feed","data":"..."}` with hex fragments and receive any completed records as raw hex with their generation. Send `{"op":"reload","expected":0,"delimiter":0}` to move from line feed to NUL. Delimiters may be NUL, line feed or ASCII record separator. A record binds the current generation on its first byte, including an empty record's delimiter. Existing partial records keep the old delimiter. An oversized record reports a single error and discards through its own delimiter. Partial records are session-local and disappear on disconnect.

Python 3.11 standard library. The synthetic demo changes the boundary on one TCP connection and recovers after an oversized record.

```sh
python3 -B -m unittest -v
python3 -B demo.py
python3 -B framing.py --port 7700
```
