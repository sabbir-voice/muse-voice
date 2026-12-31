# Muse Voice — website

ElevenLabs-style text-to-speech website: type Bengali/English/Hindi
text, pick one of 10 Microsoft neural voices (নবনীতা, প্রদীপ, তানিশা,
ভাস্কর, Aria, Guy, Sonia, Ryan, স্বরা, মধুর), emotion presets,
speed/pitch/volume sliders, generate MP3, download, SRT export,
history kept in the browser. Server is Python standard library only
(`server.py` + `ui.html`, no pip dependencies).

**Important:** without a password the site is public — anyone with
the link can use it. Set the `ACCESS_PASSWORD` environment variable
on the host; the page then asks for the password once and remembers
it in that browser. Recommended.

## Deploy on Render (free)

1. Create a Render account at render.com (sign up with GitHub).
   No card needed for free web services.
2. On Render: **New → Blueprint** → connect this `muse-voice`
   repository → Render reads `render.yaml` (free Docker web
   service) → it asks for the `ACCESS_PASSWORD` value → type your
   password → **Apply**.
3. Wait for the first deploy (several minutes). Your link will be
   like `https://muse-voice.onrender.com` (exact link shown on the
   Render dashboard). Open it → type Bengali → নবনীতা → Generate.
   First Generate asks the password once.

**Free-tier sleep (honest):** Render free web services spin down
after ~15 minutes without traffic; the first visit after that takes
roughly 30–60 seconds to wake. After waking, generation is normal
speed. This is a free-tier limit, not a bug.

Updating later: push changed files to this GitHub repo; Render
redeploys automatically.

## Local test

```
python server.py            # http://127.0.0.1:7860
ACCESS_PASSWORD=secret python server.py
PORT=10000 python server.py
```
