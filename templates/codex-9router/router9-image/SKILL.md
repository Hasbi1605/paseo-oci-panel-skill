---
name: router9-image
description: Generate or edit images through the 9Router Codex account pool (cx/gpt-image-2.6-sunburst, cx/gpt-image-2.6-flare, cx/gpt-image-1.5) without needing a direct OpenAI API key. Use this whenever asked to generate, redraw, restyle, or edit images while running on Codex via 9Router.
---

# 9Router Image Generation & Editing (`codex-9router`)

When running under **Codex via 9Router**, do **NOT** call `.system/imagegen/scripts/image_gen.py edit` or send unprefixed models to `/v1/images/edits`:
- 9Router routes image generation through **`POST ${OPENAI_BASE_URL}/images/generations`** using **`cx/`** prefixed models on your pooled Codex accounts.
- 9Router handles image editing / reference-guided generation on **`/v1/images/generations`** via JSON `images: ["data:image/<mime>;base64,..."]` (not `/v1/images/edits`).

Use the bundled zero-dependency Python CLI (`scripts/router9_image.py`, pure stdlib — no venv or pip needed):

## Generate a new image
```bash
python3 "$HOME/.codex/skills/router9-image/scripts/router9_image.py" generate \
  --prompt "Describe the subject, style, framing, lighting, and background" \
  --model cx/gpt-image-2.6-sunburst \
  --size 1024x1024 \
  --quality high \
  --out /tmp/generated.png
```

On OCI `codex-9router` (`CODEX_HOME=/home/paseo/.codex-oci-router`):
```bash
python3 /home/paseo/.codex-oci-router/skills/router9-image/scripts/router9_image.py generate \
  --prompt "..." --out /tmp/generated.png
```

## Edit or restyle from 1–16 reference images
```bash
python3 /home/paseo/.codex-oci-router/skills/router9-image/scripts/router9_image.py edit \
  --image /path/to/reference.png \
  --prompt "Keep the exact character identity and outfit, change pose..." \
  --model cx/gpt-image-2.6-sunburst \
  --size 1024x1024 \
  --quality high \
  --out /tmp/edited.png
```

## Available models on 9Router Codex pool (`cx/`)
- `cx/gpt-image-2.6-sunburst` *(default — highest fidelity)*
- `cx/gpt-image-2.6-flare` *(faster iteration)*
- `cx/gpt-image-2`
- `cx/gpt-image-1.5` *(use with `--background transparent` when transparent PNG is needed)*
