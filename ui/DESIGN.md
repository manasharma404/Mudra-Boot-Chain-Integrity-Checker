# Interface direction (owner's decisions)

The interface follows the **bcic Glasslight** design system (the owner's UI kit). Its compiled theme is in `theme/` (tokens, components,
fonts, icons) and its working home screen is `hero.html`. Where this file and the design system
disagree, this file wins: it records the owner's later decisions.

When building or polishing any screen, remove generated-looking details (glows on chrome, uppercase
labels, emoji).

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

### Decided on 30 November (after a design audit)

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

### Decided on 1 December

- **Readable hero text.** The owner found the helper text too small and faint ("meant to fade, not
  explain"). The lead sentence is 20 px in a pale blue-white with a soft glow from the key blue;
  key labels are 15 px and brighter, and the faded outer keys keep readable labels; the hero
  buttons are 48 px tall with 16 px text. All in `app.css`.
- **Launch.** Minimal and Microsoft-like: on a black screen the M lights up with a bloom, a short
  line of light passes under it, then the screen fades as the keys rise (centre first) and the
  words follow. About 1.8 s, pure CSS so it always ends. Skipped by a click or key, by
  `?report-only`, and by the system's "reduce motion" setting.
- **Start-up sound.** A tiny chime as the M lights: three soft sine tones (C6, then G6 with a quiet
  C7) and a short echo, synthesised in `app.js` (no recording), peaking about 22 dB below full
  scale and gone in about 0.6 s. Only the Mudra window plays it (`window.BCIC_APP`); a report
  file opened in a browser stays silent. If the system will not play audio without a click, it
  stays silent rather than chiming late.
