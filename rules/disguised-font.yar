/*
  Defensive detection rules for scripts disguised as fonts.

  Run:
    yara -d filename=path/to/file.ttf rules/disguised-font.yar path/to/file.ttf

  "filename" is an external string. Pass the name being checked so the rules
  can test the font or font-like extension.

  Rules:
    disguised_font_sfnt        .ttf or .otf with no real font signature
    disguised_font_webfont     .woff or .woff2 with no real font signature
    disguised_font_eot         .eot without the EOT magic 0x504C at offset 34
    disguised_font_javascript  higher confidence: text start with JavaScript words

  Real signatures accepted at offset 0:
    00010000, "true", "typ1", "OTTO", "ttcf", "wOFF", "wOF2".
  For .eot the magic number 0x504C is stored little-endian as 4C 50 at
  offset 34.

  Git LFS pointer text and HTML error pages are excluded on purpose. They are
  harmless causes of a non-font start in a font-named file and must not fire.

  Limits:
  - A script with valid font bytes in front is missed by every rule.
  - Only .ttf, .otf, .woff, .woff2 and .eot names are checked.
  - The JavaScript rule is a word heuristic, not a parser. A script without
    require(, module.exports, function, const, eval or global only hits the
    broad rule.
*/

rule disguised_font_sfnt {
  meta:
    description = "A .ttf or .otf file does not start with a real font signature"
    confidence = "medium"
    category = "disguised_font"
  strings:
    $lfs = "version https://git-lfs.github.com/spec/v1"
    $html_doctype = "<!doctype html" nocase
    $html_tag = "<html" nocase
  condition:
    filename matches /\.(ttf|otf)$/i and
    not (
      uint32be(0) == 0x00010000 or
      uint32be(0) == 0x74727565 or
      uint32be(0) == 0x74797031 or
      uint32be(0) == 0x4F54544F or
      uint32be(0) == 0x74746366 or
      uint32be(0) == 0x774F4646 or
      uint32be(0) == 0x774F4632
    ) and
    not $lfs at 0 and
    not ($html_doctype at 0 or (uint8(0) == 0xEF and $html_doctype at 3)) and
    not ($html_tag at 0 or (uint8(0) == 0xEF and $html_tag at 3))
}

rule disguised_font_webfont {
  meta:
    description = "A .woff or .woff2 file does not start with a real font signature"
    confidence = "medium"
    category = "disguised_font"
  strings:
    $lfs = "version https://git-lfs.github.com/spec/v1"
    $html_doctype = "<!doctype html" nocase
    $html_tag = "<html" nocase
  condition:
    filename matches /\.(woff|woff2)$/i and
    not (
      uint32be(0) == 0x00010000 or
      uint32be(0) == 0x74727565 or
      uint32be(0) == 0x74797031 or
      uint32be(0) == 0x4F54544F or
      uint32be(0) == 0x74746366 or
      uint32be(0) == 0x774F4646 or
      uint32be(0) == 0x774F4632
    ) and
    not $lfs at 0 and
    not ($html_doctype at 0 or (uint8(0) == 0xEF and $html_doctype at 3)) and
    not ($html_tag at 0 or (uint8(0) == 0xEF and $html_tag at 3))
}

rule disguised_font_eot {
  meta:
    description = "An .eot file has no EOT magic 0x504C at offset 34 and no real font signature"
    confidence = "medium"
    category = "disguised_font"
  strings:
    $lfs = "version https://git-lfs.github.com/spec/v1"
    $html_doctype = "<!doctype html" nocase
    $html_tag = "<html" nocase
  condition:
    filename matches /\.eot$/i and
    not (
      uint16(34) == 0x504C or
      uint32be(0) == 0x00010000 or
      uint32be(0) == 0x74727565 or
      uint32be(0) == 0x74797031 or
      uint32be(0) == 0x4F54544F or
      uint32be(0) == 0x74746366 or
      uint32be(0) == 0x774F4646 or
      uint32be(0) == 0x774F4632
    ) and
    not $lfs at 0 and
    not ($html_doctype at 0 or (uint8(0) == 0xEF and $html_doctype at 3)) and
    not ($html_tag at 0 or (uint8(0) == 0xEF and $html_tag at 3))
}

rule disguised_font_javascript {
  meta:
    description = "A font-named file starts with text containing JavaScript words"
    confidence = "high"
    category = "disguised_font"
  strings:
    $lfs = "version https://git-lfs.github.com/spec/v1"
    $html_doctype = "<!doctype html" nocase
    $html_tag = "<html" nocase
    $nul = "\x00"
    $js_require = "require("
    $js_module = "module.exports"
    $js_function = "function"
    $js_const = "const"
    $js_eval = "eval"
    $js_global = "global"
  condition:
    filename matches /\.(ttf|otf|woff|woff2|eot)$/i and
    not (
      uint32be(0) == 0x00010000 or
      uint32be(0) == 0x74727565 or
      uint32be(0) == 0x74797031 or
      uint32be(0) == 0x4F54544F or
      uint32be(0) == 0x74746366 or
      uint32be(0) == 0x774F4646 or
      uint32be(0) == 0x774F4632 or
      uint16(34) == 0x504C
    ) and
    not $lfs at 0 and
    not ($html_doctype at 0 or (uint8(0) == 0xEF and $html_doctype at 3)) and
    not ($html_tag at 0 or (uint8(0) == 0xEF and $html_tag at 3)) and
    (
      uint8(0) == 0x09 or
      uint8(0) == 0x0A or
      uint8(0) == 0x0D or
      (uint8(0) >= 0x20 and uint8(0) <= 0x7E)
    ) and
    not ($nul in (0..255)) and
    any of ($js_*)
}
