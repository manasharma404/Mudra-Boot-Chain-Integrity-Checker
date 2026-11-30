# Glasslight theme for bcic's interface

Drop this folder into the kit's `ui/`. Everything is local: no CDN, no web fonts from the internet.

- `tokens.css`: colours, glows, spacing, radii and type, compiled from the design system's tokens.
- `bundle.css`: the components (`.gl-stage`, `.gl-key`, `.gl-keyrow`, `.gl-btn`, `.gl-nav`, `.gl-badge`, `.gl-card`, `.gl-witness`, `.gl-table`). Load it after `tokens.css`.
- `fonts/`: Geist, Geist Mono and Michroma (all SIL Open Font License 1.1).
- `icons/`: the mode and status glyphs, stroke `currentColor`, ready to inline.
- `../hero.html`: the home screen, working: click a key or use the arrow keys to move the light. It reads `window.BCIC_REPORT` for the headline when the app injects it.

In `app.py`, create the window with `background_color='#000000'` so it never flashes white.
The full guide, with every rule and live previews, is the bcic Glasslight design system.
