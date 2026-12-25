# Deploy on Render Free

This Blueprint deploys Ultron's mobile web app and API to Render's Free web
service. It uses Gemini 3.5 Flash-Lite through Google's Gemini API Free Tier.
Render says a payment method is not required for a Free service. Google AI
Studio's free API access is account-eligible and subject to its own quotas.

## Create the service

1. Create a Render account and choose **New → Blueprint**.
2. Select a GitHub repository containing this version of OpenUltron and
   `render.yaml`.
3. Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/apikey).
   Keep the key private.
4. Enter the key as `GEMINI_API_KEY` when Render asks for the Blueprint secret.
5. Apply the Blueprint and wait for `/health` to become healthy.
6. Open the service's public URL on your iPhone.
7. In **Settings → Connection**, enter the generated `OPENJARVIS_API_KEY` from
   Render's Environment page. Then open `/ultron` for the voice interface.

The web page itself is public, but Ultron's API routes require the generated
API key. This deployment disables the local PC-pairing check because a hosted
service has no PC to pair with; API calls still require the generated
`OPENJARVIS_API_KEY`. The Blueprint sets `PORT` and the server port to Render's
default `10000`.

## Free-tier limits

Render's Free web service sleeps after 15 minutes without inbound traffic and
may take about a minute to wake on the next request. It shares 750 free
instance-hours per workspace each month. The filesystem is temporary, so
server-side memory, settings, and tokens can be lost after a restart or sleep.
Ultron's conversation history remains in the iPhone browser's local storage.

Google's Gemini API Free Tier can have request limits and may not be available
to every account. Google says data sent through free-tier Gemini API use may
be used to improve its products. If AI Studio asks for billing details or
rejects free API use for your account, this setup cannot use Gemini without
billing. Avoid adding a paid billing method if you want the deployment to
remain free.
