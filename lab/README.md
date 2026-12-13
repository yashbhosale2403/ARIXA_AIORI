# ARIXA Live Lab

A small attack lab on private Docker networks on your own computer. Its servers stream their logs to ARIXA while they are written, and ARIXA analyses them live.

| Container | Role | Time zone | Clock |
|---|---|---|---|
| web01 | nginx web server, outside 203.0.113.10 | Europe/London | correct |
| bastion | SSH jump host | Asia/Kolkata | correct |
| db01 | database server | America/New_York | **3 minutes slow** |
| attacker | runs the attacks in `tools/attacks/` | outside 203.0.113.66 | |
| normal-traffic | office host 10.20.0.20: admin logins and browsing | | |

Every server runs `agent/arixa_agent.py`. The agent sends each new complete line, together with the server's time zone, to `POST /api/live/ingest/`. The request carries a bearer token. ARIXA:

1. hashes every batch,
2. seals the stream into evidence segments every 30 s (SHA-256 manifest + chain of custody),
3. parses the lines,
4. runs the detection rules about every 1.5 s.

db01's chronyd line reports the 3-minute error. The clock check turns it into a "+180 s" suggestion. Apply it, and the pivot from bastion to db01 (R6 lateral movement) shows up.

## Use it

1. Start Docker Desktop.
2. Run the Django app on this computer and sign in.
3. Open **Live Lab**: `/live/`.
4. **Start lab** builds and starts the containers. The first start takes a few minutes.
5. **Launch attack** runs these steps against the lab containers only:
   - a scan
   - SQL injection, path traversal and a web shell on web01
   - SSH password guessing on bastion
   - a pivot to db01 that reads `/etc/shadow` and runs `mysqldump`
6. Apply the **+180 s** clock fix when the banner offers it.
7. **Stop** removes the containers and keeps the timeline. **Reset** also clears the case.

The lab controls only work from this computer (127.0.0.1), behind the login. They are a fixed list of `docker compose` commands. They are off on hosted deployments, and `ARIXA_ENABLE_LAB=0` turns them off anywhere.

The ingest token is in `src/keys/live_token.txt`, which is created on first use and is never committed. `ARIXA_LIVE_TOKEN` overrides it.

## Stream a real server, or replay a saved log

The agent uses only the Python standard library:

```bash
python3 arixa_agent.py --url http://ARIXA-HOST:8000 --token TOKEN --follow /var/log/auth.log=myhost/auth.log
python3 arixa_agent.py --url http://127.0.0.1:8000 --token TOKEN --tz America/New_York \
    --replay ../../SAMPLE_LOGS_READY_TO_USE/03B_Database_Server_NewYork_auth.log=db01/auth.log --rate 20
```

Replay mode is the backup for a demo without Docker.
