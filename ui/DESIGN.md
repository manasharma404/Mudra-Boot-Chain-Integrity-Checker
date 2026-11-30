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

## Open (ask the owner)

- Is "Mudra" the product name shown in the interface, replacing "bcic"? (The command stays `bcic`
  unless decided otherwise.)
- The centre key needs a square, single-colour mark legible at 48px. The wordmark is too wide:
  use the "M" alone, cropped from the wordmark?
- How the finger is made: a rendered clip (Blender or Spline, made by the owner or a teammate),
  or an illustrated finger drawn in SVG/CSS (less realistic, no 3D tool needed).
