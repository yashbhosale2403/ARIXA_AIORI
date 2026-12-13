# Local AI (no cloud)

ARIXA's AI features (incident story, plain-English search, parsing-gap helper) can run on
this computer instead of Google Gemini. The model runs in a Docker container with
[Ollama](https://ollama.com); log text never leaves the machine.

## Use it

1. Open the case dashboard, go to the **AI Copilot** tab.
2. Set **Where the AI runs** to **Local**.
3. Press **Start local AI**. The first start downloads the Ollama image and the model
   (about 7 GB in total); later starts take seconds. The model stays loaded, so answers are fast.

Switch back to **Cloud** at any time. Every switch is written to the chain of custody
(`AI_MODE_CHANGED`), and every AI call records `"where": "local"` or `"cloud"`.

In Local mode a failed or stopped model gives the rule-based summary. It never falls back to the cloud.

## Speed

| Setup | Incident story |
|---|---|
| NVIDIA GPU (8 GB), `qwen2.5:7b` | a few seconds |
| CPU only, `qwen2.5:7b` | 1-3 minutes |
| CPU only, `qwen2.5:3b` | under a minute, more rule-based fallbacks |

ARIXA starts the container with the GPU and falls back to the CPU if Docker cannot use it.

## Settings (`src/.env`)

```
AI_MODE=local            # starting position of the switch (default: cloud)
OLLAMA_MODEL=qwen2.5:7b  # any Ollama model name
OLLAMA_URL=http://127.0.0.1:11434
```

## By hand

```
docker compose -p arixa-ai -f local-ai/docker-compose.yml -f local-ai/docker-compose.gpu.yml up -d
docker exec arixa-ollama ollama pull qwen2.5:7b
docker compose -p arixa-ai -f local-ai/docker-compose.yml down   # keeps the downloaded model
```

The container listens on `127.0.0.1` only. Start and stop from the dashboard work only on the
computer running ARIXA (the same rule as the Docker lab), never on the hosted copy.
