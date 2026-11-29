# M17 embedded fonts

Current implementation embeds Inter-subset.ttf and JetBrainsMono.ttf from vendor/fonts with their SIL OFL licenses; default egui fonts remain fallbacks. Icons are vector drawings, not font glyphs. Unused Phosphor is not shipped, as allowed by round-4 review.

## Historical implementation note (superseded)

The external download command was BLOCKED: no approval channel available. It did not run. No font binaries or license files have been fabricated or substituted. Production currently uses the existing egui fonts; named icons are explicit vector drawings (not missing-glyph substitutions).

Parent interactive turn must download and verify these upstream assets, vendor their licenses, and register font bytes with `egui::FontDefinitions`:

- Inter regular: https://raw.githubusercontent.com/google/fonts/main/ofl/inter/Inter%5Bopsz,wght%5D.ttf
- Inter OFL: https://raw.githubusercontent.com/google/fonts/main/ofl/inter/OFL.txt
- Roboto Mono: https://raw.githubusercontent.com/google/fonts/main/ofl/robotomono/RobotoMono%5Bwght%5D.ttf
- Roboto Mono OFL: https://raw.githubusercontent.com/google/fonts/main/ofl/robotomono/OFL.txt
- Font Awesome solid: https://raw.githubusercontent.com/FortAwesome/Font-Awesome/6.x/webfonts/fa-solid-900.ttf
- Font Awesome license: https://raw.githubusercontent.com/FortAwesome/Font-Awesome/6.x/LICENSE.txt

Full variable fonts may exceed the 1.5 MB aggregate limit. Prefer static regular instances and/or Latin+needed-glyph subsets using fontTools in the parent (no new Rust crates). Preserve upstream license files. Verify final byte count and named glyph cmap coverage before claiming the font requirement complete. No font installation, OS settings access, native app launch, or download retry was attempted after the block.
