# Demo data

`seed_demo.py` fills a **local** collector with a made-up office, Acme Logistics: five PCs, five users, a day and a
half of ordinary activity, and five simulated attacks. It produced every screenshot in `docs/screenshots/`.
Nothing in it comes from a real network.

1. Build the collector and create the five demo agents from a fresh folder:
   ```
   for h in FRONTDESK-01 ACCOUNTS-02 MANAGER-03 WAREHOUSE-04 BOARDROOM-05; do
     printf "%s " $h >> agent-keys.txt; logdrift-collector gen-agent $h | tail -1 >> agent-keys.txt
   done
   ```
2. Create a dashboard user: `echo <a password> | logdrift-collector reset-user demo`
3. Start `logdrift-collector` in that folder. Without `cert.pem`/`key.pem` it serves plain HTTP on port 8443, so
   only do this on a test machine.
4. Run `python seed_demo.py <that folder>`, then sign in at `http://127.0.0.1:8443/`.

The script sends events through the same `/ingest` and `/agent/inventory` endpoints a real agent uses, so the
incidents come from the real rule engine.
