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

### No finger

The owner dropped the finger on 30 November, after trying a CSS scanline version: there is no finger
in the interface, no rendered intro clip and no 3D hand. Do not add one or propose one. The hero is
the live glass key row as designed.

### Logo

`theme/icons/logo-mudra-wordmark.svg`: the owner's "Mudra." wordmark, white on transparent,
1822x1822 canvas.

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
  power-on, black glass keys, one lit indicator, instrument readouts. Moments: the lit key row
  (hero); the PCR replay as a register readout, matching rows joined by a light line.
  Signature: light means trust.
