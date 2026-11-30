# The finger-press intro: brief for the person rendering it

The home screen's signature moment: a real-looking finger rises from below and presses the
centre glass key, which lights up electric blue; then the clip fades into the live, clickable
key row that the page draws in CSS. Render it in **Spline** (easier) or **Blender**.

Use your own models and our own logo. Never trace, reuse or screen-record the reference image or
any part of Framer's site: it is another company's marketing art.

## What to deliver

| | |
| --- | --- |
| Files | `ui/intro.webm` (VP9) and `ui/intro.mp4` (H.264), same content |
| Size | 1920 x 1080, 30 fps, 3 to 4 seconds, under 4 MB each, no audio |
| Background | pure black `#000000` everywhere (the page blends the clip with "screen", so black must be exactly black) |
| Last frame | must match the live page's lit Verdict key exactly (see framing), then hold 0.3 s |

Only `intro.webm` is wired up today; tell me when the files exist and I will add the MP4 fallback.

## Framing (match the live page so the hand-off is invisible)

Open `bcic report` output or `ui/index.html` at 1920 x 1080 and screenshot it: that is your
reference plate. In it:

Measured on the live page at 1920 x 1080 (30 November):

- Five glass keys in a row, centred horizontally; key centres at **35% of the height** (y = 381 px).
- Key size **150 px** (11% of the width, capped at 150), corners 25% of the side (about 38 px),
  gap between keys **42 px** (28% of the side).
- The centre key's middle is at x = 952 px when the window shows a scrollbar, 960 px without.
- Order left to right: History, Plain, **Verdict (centre, the Mudra "M")**, Expert, What-if.
- Camera straight on, very slight downward tilt is fine; no perspective that moves the keys
  away from their screen positions in the last frame.

## Look

- Keys: dark glass, thick bevel, faint top sheen; rims catch the light only on the side facing the
  lit key. Icons and the M are flat white line art (`ui/theme/icons/*.svg`,
  `ui/theme/icons/logo-mudra-mark.svg`).
- Light: the centre key glows from inside: white-hot core, then the blues `#def5ff`, `#7fc6f2`,
  `#1d8cd4`, `#0067bc`, `#003e81`, fading to black. Bloom on the neighbours only, falling off with
  distance. No purple, no other hues.
- Finger: a real index finger, natural skin, soft rim light from the key; enters from the bottom
  edge, slightly right of centre, nail up.

## Timing

| Time | What happens |
| --- | --- |
| 0.0 - 0.6 s | Keys visible, unlit, faint. |
| 0.6 - 1.6 s | Finger rises into frame and approaches the centre key. |
| 1.6 - 1.8 s | Press: key moves 2 px down, light floods on (fast). |
| 1.8 - 2.6 s | Finger withdraws down and out of frame; light settles. |
| 2.6 - 3.0 s | Hold on the lit row: this must equal the live page. |

## How it plugs in

Put the file at `ui/intro.webm`. `bcic report` and the app embed it automatically; the page plays it
once at launch, then fades to the live keys. Without the file, or for people who ask their system
for reduced motion, the page starts on the live keys.
