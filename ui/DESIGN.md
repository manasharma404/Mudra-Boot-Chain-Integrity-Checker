# Interface direction (owner's decisions)

The interface follows the **bcic Glasslight** design system (the owner's UI kit). Its compiled theme is in `theme/` (tokens, components,
fonts, icons) and its working home screen is `hero.html`. Where this file and the design system
disagree, this file wins: it records the owner's later decisions.

When building or polishing any screen, run the `/unslop` skill over it to remove generated-looking
details.

## Decided

### Status tags: replace `.gl-badge`

The current `.gl-badge` (10px Michroma, uppercase, wide letter-spacing) looks machine-made. Replace it
with the owner's reference style (a picture of four status pills, kept outside the repo):

- Sentence case words: "Secure", "Needs attention", "Problem", "Info". No uppercase, no letter-spacing.
- Geist, medium weight, about 15-16px, comfortably padded pill (about 8px 16px), full radius.
- Fill: the status colour at low strength on the dark ground (about 12%).
  Border: 1px of the status colour at about 35-40%. Text and icon: a light tint of the status colour.
- Icon: an outline glyph (check in a circle, a spinner-like burst for pending, an envelope-arrow
  for submitted, a cross in a circle for failed), stroke matching the text, before the word.
- Reference palette, per state: teal-green (success), amber (pending), periwinkle-indigo
  (submitted/info), pink-magenta (failed). Map onto bcic's `ok`, `warn`, `info`, `danger`, keeping
  the rule that status is never shown by colour alone.

### The finger-choosing animation: keep it

The home screen's signature moment is a finger pressing the centre glass key of the row, in the
style of the owner's reference: a row of dark glass keys in a black void, the centre key lit
electric blue from inside with a strong bloom, its neighbours lit only by spill, a real-looking
finger touching the lit key from below, white headline and two pill buttons underneath. Replicate
that look as closely as possible, with bcic's own logo on the lit key, never the reference's logo,
text or footage (the reference is another company's marketing image).

Build order from the design system's "3D, video and the finger" section still applies: live CSS keys
first (done in `hero.html`), then the finger as a rendered intro clip, then real-time 3D only if
WebGL runs well in pywebview.

### Logo

`theme/icons/logo-mudra-wordmark.svg`: the owner's "Mudra." wordmark, white on transparent,
1822x1822 canvas. ("Mudra" is a hand gesture, which ties to the finger-press animation.)

### Decided on 30 November (after the /unslop audit)

- **Keep as designed:** the glow (lit key, bloom, sky), the film grain, the breathing bloom and
  the key tilt. The audit flagged them; the owner keeps them. Do not "fix" them.
- **Change only:** every uppercase, letter-spaced label becomes sentence case in Geist (key
  labels, eyebrow, counts, evidence labels, table headers, credits), and status uses the pill
  tags above. Overrides live in `app.css`, loaded after the theme, so `theme/` stays as delivered.
- **Name:** the interface says **Mudra**. The command, package and repository stay `bcic`.
- **Centre key mark:** the slanted M alone, cropped from the wordmark (`theme/icons/logo-mudra-mark.svg`).
- **Keys switch the view:** Verdict (centre, default): the verdict and what to do. Plain: every
  finding in plain words, readiness, "sources agree". Expert: facts and evidence, witnesses, the
  PCR readout, key stores. History and What-if say plainly that they arrive with blocks B5 and B6.
- **Direction (approved, minus the glow changes):** product: a Linux checker that says, plainly
  and in full detail, whether you can trust how your laptop started and whether it is ready for
  the 2026 Secure Boot change. Character: exact, calm, a little cinematic. World: a machine at
  power-on, black glass keys, one lit indicator, instrument readouts. Moments: the finger pressing
  the lit key (hero); the PCR replay as a register readout, matching rows joined by a light line.
  Signature: light means trust.
- **Finger (decided later on 30 November, replaces the rendered clip):** drawn in CSS as a hand of
  screen-horizontal scanlines, like an old TV, in the Glasslight blues (`finger.css`, `finger.js`).
  It appears only while the pointer is close to a key or a hero button: powers on like a CRT,
  unfolds out of a fist joint by joint with an exaggerated overshoot, follows with spring physics
  (the hand leans against its motion), presses the button it is over, tears and flickers at random,
  and folds and collapses to a line when the pointer leaves. Off on touch screens and with reduced
  motion. `FINGER.md` (a rendered intro clip) is optional now.
