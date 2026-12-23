=========================
lxml_html_clean changelog
=========================


Unreleased
==========

Bugs fixed
----------

* ``word_break()`` and ``word_break_html()`` no longer take quadratic time on
  text with many long words or with very long words. A long word that also
  occurs inside another word no longer causes that other word to be broken at
  the wrong position.


0.4.9 (2026-12-23)
==================

Bugs fixed
----------

* Fixed an XSS vulnerability in ``Cleaner(comments=False)`` and in the
  default ``Cleaner``. In foreign content (``<svg>``/``<math>``), an HTML5
  browser parses ``<style>`` in data state instead of raw text, so a markup
  declaration or comment opener such as ``<!--``, ``<!``, ``<?`` or
  ``<![CDATA[`` inside ``<style>`` -- including one smuggled inside a CSS
  comment -- put the browser tokenizer into a comment-like state. A
  bang-terminated comment (``<!--!>``) further ahead, for example in a kept
  comment or in an attribute value serialized as a server-side include,
  then closed that state and the following markup ran as live HTML even
  though libxml2 treated it as inert comment text. Such openers in
  ``<style>`` are now neutralized (the whole style is removed when the
  opener sits outside a CSS comment, the CSS comment is replaced with
  ``/* deleted */`` when it sits inside), and comments that an HTML5
  browser closes differently from libxml2 (a body starting with ``>`` or
  ``->``, containing ``--!>`` or ``-->``, or ending in ``--!``) are now
  dropped when comments are kept. As a side effect of the stricter checks,
  ``<style>`` content that contains one of these sequences outside a CSS
  comment (e.g. in a CSS string such as ``content: "<!--"``) now causes the
  whole style to be removed; previously such content was kept verbatim
  (GHSA-qgr5-rrvv-9mx2). Reported by @GeniusKangaroo.

* Fixed a quadratic-time denial of service in ``autolink()`` and
  ``autolink_html()``. ``_link_text()`` re-searched the remaining text and
  re-sliced it for every link found -- including links skipped because of
  ``avoid_hosts`` -- so autolinking grew quadratic in the number of links,
  taking minutes for megabyte-size texts. The text is now processed with
  offsets into the original string and each regular expression's upcoming
  candidates are kept between iterations, so every part of the text is
  searched at most once per regular expression (GHSA-v93c-8m8x-93pv).
  Reported by Adam Palmer (CWA Security).


0.4.8 (2026-12-17)
==================

Bugs fixed
----------

* Fixed an XSS vulnerability in the default ``Cleaner``. Some libxml2 versions
  serialize an attribute value shaped like ``<!-- ... -->`` without escaping
  ``<`` and ``>`` (an HTML server-side-include special case). When such a value
  sat on an element inside a raw-text element such as ``<noscript>`` and
  contained a literal ``</noscript>``, a scripting-enabled browser closed the
  ``<noscript>`` at that point and ran the following markup, even though the
  cleaner only ever saw an attribute value. Attributes whose value contains an
  end tag that would close a raw-text ancestor are now dropped, regardless of
  the libxml2 version in use (GHSA-3323-fw74-8g2x). Reported by Aleksandr
  Kovalko (@gistrec).

* Fixed an XSS vulnerability where a kept processing instruction
  (``processing_instructions=False``) in an XML-parsed tree could break out of
  the bogus comment a browser renders it as. libxml2 writes a PI verbatim as
  ``<?target data>``, but a browser ends it at the first ``>`` -- or, inside a
  raw-text element such as ``<noscript>``, at the ancestor's end tag -- turning
  the rest of the data into live markup. Kept PIs whose data contains ``>`` or
  an end tag closing a raw-text ancestor are now dropped. Reported by
  @parker003.

* Fixed several XSS vulnerabilities that only affected trees built by an XML
  parser (``lxml.html.xhtml_parser`` / ``lxml.html.XHTMLParser``), where names
  keep their original case and namespace, and that are later serialized as
  HTML. The cleaner now compares attribute and tag names case- and
  namespace-insensitively, so upper-case or prefixed event handlers
  (``OnError``, ``ONCLICK``), link attributes (``HREF="javascript:..."``,
  ``xlink:HREF``) and script or style tags (``<SCRIPT>``, an SVG/MathML-
  namespace ``<script>`` or ``<style>``) no longer survive
  ``safe_attrs_only=False`` / ``remove_unknown_tags=False``. HTML-string input
  and the default ``Cleaner()`` were not affected (GHSA-3f64-pc2w-pr3h and
  GHSA-h92m-gjx3-6mcc; subsumes the upper-case ``OnError`` report
  GHSA-vjxv-5pfx-4p7f). Reported by @parker003, Eurico Nicacio (@euriconicacio)
  and SangHyun Park (@zzado).

* Fixed an XSS vulnerability where text following a child node of a
  ``<style>`` element (its tail) was not sanitized. In an XML-parsed tree a
  ``<style>`` can contain child elements, and the unchecked tail was emitted
  unescaped on HTML serialization, allowing ``</style><img src=x
  onerror=...>`` to break out of the style element under the default
  ``Cleaner`` (GHSA-gv9m-3q9p-xh36). Child elements of a ``<style>`` are now
  flattened to text before sanitization. Reported by @parker003.

* Fixed a CSS ``@import`` filter bypass in the default configuration. A
  ``/*`` inside a CSS string literal was treated as a comment start, so an
  escaped ``@import`` placed between a string containing ``/*`` and a later
  string containing ``*/`` was hidden from the filter and kept, letting a
  page load an attacker-controlled stylesheet (GHSA-v9qw-6h72-8f88). CSS
  comment scanning now skips string literals, and dangerous content hidden in
  a comment is detected and removed per comment span regardless of how the
  browser tokenizes it. Reported by @parker003.

* Fixed an XSS vulnerability in the default ``Cleaner`` where a suspicious CSS
  comment could survive sanitization. ``_remove_sneaky_css_comments`` replaced
  each flagged comment with a whole-string ``str.replace``; when an earlier
  comment was a suffix of a later one, the later comment no longer matched and
  its body -- for example inside ``<svg>``/``<math>``/``<noscript><style>`` --
  was left in the output. The replacement is now a single positional pass
  (GHSA-2vjc-hhrc-5c47). Reported by Adam Palmer, CWA Security (@adam-palmer1).

* Fixed quadratic (ReDoS-style) processing time in the default
  ``clean_html()``. Removing many ``remove_tags`` / unknown / kill elements
  called ``drop_tag()`` / ``drop_tree()`` once per element, which is O(n^2) in
  the number of siblings; a single bulk pass is now used instead
  (GHSA-p56g-5pvh-xcj2, reported by @parker003). Replacing many distinct
  dangerous ``<style>`` CSS comments used a whole-string ``str.replace`` per
  comment, also O(n^2); the replacement is now a single linear pass
  (GHSA-g79m-65xp-2gf2, reported by SangHyun Park (@zzado); also reported as
  GHSA-gmqm-frhc-gchq by @parker003 and GHSA-q2xf-656w-gc65 by Aariv Patel
  (@draarivpatel-ui)).

* Fixed an unhandled exception (crash) when a killed element was nested inside
  another killed element, such as ``<textarea><script>``: the inner element was
  already detached when its removal was attempted. The bulk removal above no
  longer drops elements one by one, so it no longer hits this
  (GHSA-4qrv-ph4h-32cc). Reported by Gideon Opukeme (@Gideon145).


0.4.7 (2026-11-26)
==================

Bugs fixed
----------

* Fixed an XSS vulnerability when ``safe_attrs_only=False`` was used. With
  ``javascript=True`` (the default) the cleaner only scrubs script from the
  attributes listed in ``lxml.html.defs.link_attrs``, so two kinds of
  script-bearing attributes slipped through. ``srcdoc`` on ``<iframe>`` holds
  a whole HTML document that the browser renders (and that takes priority
  over a whitelisted ``src``), giving no-interaction XSS when an iframe is
  kept via ``host_whitelist``. ``to``/``from``/``by``/``values`` on the SVG
  animation elements ``<set>``/``<animate>``/``<animateTransform>`` with
  ``attributeName="href"`` set a ``javascript:`` URL on the enclosing SVG
  ``<a>`` at runtime (also requires ``remove_unknown_tags=False`` and a
  click). Both are now removed when ``javascript=True``. This is the same
  class of incomplete-blocklist issue as GHSA-4jhm-jv67-739f. The default
  ``Cleaner()`` uses ``safe_attrs_only=True`` and was never affected.
  (CVE-2026-141556)

* Fixed an XSS vulnerability when ``comments=False`` was used to keep
  comments. libxml2 parses the content of raw-text elements such as
  ``<noscript>`` as markup, so a payload like
  ``<noscript><!--</noscript><img src=x onerror=alert(1)>--></noscript>``
  was preserved as a single, seemingly inert comment node. A browser with
  scripting enabled instead treats the ``<noscript>`` body as raw text,
  closes it at the ``</noscript>`` inside the comment and runs the following
  markup, executing the ``onerror`` handler without any user interaction.
  Comments are now dropped when they contain an end tag that would close a
  raw-text ancestor element (``noscript``, ``noembed``, ``noframes``,
  ``iframe``, ``xmp``, ``title``, ``textarea``, ``style``, ``script``,
  ``plaintext``). This is the same class of parser differential as
  GHSA-5jfw-gq64-q45f, which had only been addressed for ``<style>`` text.
  The default ``Cleaner()`` removes all comments and was never affected.
  Benign comments, including commented-out markup inside ordinary elements,
  are kept. (CVE-2026-141555)


0.4.6 (2026-10-26)
==================

Bugs fixed
----------

* Fixed a ReDoS (regular expression denial of service) vulnerability in the
  CSS ``expression()`` sanitizer. The pattern ``expression\s*\(.*?\)`` with
  ``re.S`` was quadratic when input contained many ``expression(`` tokens
  without a closing parenthesis. The body is now bounded to 1024 characters;
  longer bodies are handled fail-closed by ``_has_sneaky_javascript()``, which
  drops the entire style. Reported by Brian Willows.

* Fixed a ReDoS vulnerability in the conditional comment detector used when
  ``comments=False``. The pattern ``\[if\s+.*?]\s*>`` with ``re.S`` was
  quadratic when comment text contained many ``[if`` tokens without a closing
  ``]>``. Replaced with a linear two-pass search. Reported by Brian Willows.

* Fixed a ReDoS vulnerability in the CSS comment stripper. The pattern
  ``/\*.*?\*/`` with ``re.S`` was quadratic when style content contained many
  ``/*`` tokens without a closing ``*/``. Replaced with a linear
  ``str.find()``-based scan. Reachable under default configuration via
  ``<style>`` element content.

* Fixed a ReDoS vulnerability in the image data-URL scanner. The pattern
  ``data:image/(.+?);base64,`` was quadratic when input contained many
  ``data:image/`` tokens without a following ``;base64,``. The MIME subtype
  body is now bounded to 255 characters. Reachable under default configuration
  via link attributes and ``<style>`` element content.

0.4.5 (2026-05-20)
==================

Bugs fixed
----------

* Fixed a security vulnerability where ``javascript:`` URLs in ``xlink:href``
  attributes were not sanitized when``safe_attrs_only=False``, allowing
  cross-site scripting (XSS) attacks. The fix requires ``lxml>=6.1.1``,
  which adds ``xlink:href`` to the set of link attributes iterated by
  ``rewrite_links()``. Reported by Guillem Lefait (@glefait). (CVE-2026-49825)

0.4.4 (2026-02-26)
==================

Bugs fixed
----------

* Fixed a bug where Unicode escapes in CSS were not properly decoded
  before security checks. This prevents attackers from bypassing filters
  using escape sequences. (CVE-2026-28348)
* Fixed a security issue where ``<base>`` tags could be used for URL
  hijacking attacks. The ``<base>`` tag is now automatically removed
  whenever the ``<head>`` tag is removed (via ``page_structure=True``
  or manual configuration), as ``<base>`` must be inside ``<head>``
  according to HTML specifications. (CVE-2026-28350)

0.4.3 (2025-10-02)
==================

Maintenance
-----------

* Tests updated to work correctly with new lxml and libxml2 releases.
* Python 3.6 and 3.7 are no longer tested.
* Improved documentation about CSS removal behavior.

0.4.2 (2025-04-09)
==================

Bugs fixed
----------

* `lxml_html_clean` now correctly handles HTML input as bytes
  as it did before the 0.2.0 release.

0.4.1 (2024-11-15)
==================

Bugs fixed
----------

* Removed superfluous debug prints.

0.4.0 (2024-11-12)
==================

Bugs fixed
----------

* The ``Cleaner()`` now scans for hidden JavaScript code embedded
  within CSS comments. In certain contexts, such as within ``<svg>`` or ``<math>`` tags,
  ``<style>`` tags may lose their intended function, allowing comments
  like ``/* foo */`` to potentially be executed by the browser.
  If a suspicious content is detected, only the comment is removed. (CVE-2024-52595)

0.3.1 (2024-10-09)
==================

Features added
--------------

* Do not parse URL addresses when it is not necessary.

0.3.0 (2024-10-09)
==================

Features added
--------------

* Parsing of URL addresses has been enhanced and Cleaner removes ambiguous URLs.

0.2.2 (2024-08-30)
==================

Bugs fixed
----------

* sdist now includes all test files and changelog.

0.2.1 (2024-08-29)
==================

Bugs fixed
----------

* Memory efficiency is now much better for HTML pages where cleaner removes
  a lot of elements. (#14)


0.2.0 (2024-07-29)
==================

Features added
--------------

* ASCII control characters (except HT, VT, CR and LF) are now removed
  from string inputs before they're parsed by lxml/libxml2.

0.1.1 (2024-04-05)
==================

Bugs fixed
----------

* Regular expresion for image data URLs now supports multiple data
  URLs on a single line.


0.1.0 (2024-02-26)
==================

First official release of the split project.


Relevant changes from lxml project before the split
===================================================

This part contains releases of lxml project containing important changes
related to HTML Cleaner functionalities.

5.1.0 (2024-01-05)
==================

Bugs fixed
----------

* The HTML ``Cleaner()`` interpreted an accidentally provided string parameter
  for the ``host_whitelist`` as list of characters and silently failed to reject any hosts.
  Passing a non-collection is now rejected.


4.9.3 (2023-07-05)
==================

Bugs fixed
----------

* A memory leak in ``lxml.html.clean`` was resolved by switching to Cython 0.29.34+.

* URL checking in the HTML cleaner was improved.
  Patch by Tim McCormack.


4.6.5 (2021-12-12)
==================

Bugs fixed
----------

* A vulnerability (GHSL-2021-1038) in the HTML cleaner allowed sneaking script
  content through SVG images (CVE-2021-43818).

* A vulnerability (GHSL-2021-1037) in the HTML cleaner allowed sneaking script
  content through CSS imports and other crafted constructs (CVE-2021-43818).


4.6.3 (2021-03-21)
==================

Bugs fixed
----------

* A vulnerability (CVE-2021-28957) was discovered in the HTML Cleaner by Kevin Chung,
  which allowed JavaScript to pass through.  The cleaner now removes the HTML5
  ``formaction`` attribute.


4.6.2 (2020-11-26)
==================

Bugs fixed
----------

* A vulnerability (CVE-2020-27783) was discovered in the HTML Cleaner by Yaniv Nizry,
  which allowed JavaScript to pass through.  The cleaner now removes more sneaky
  "style" content.


4.6.1 (2020-10-18)
==================

Bugs fixed
----------

* A vulnerability was discovered in the HTML Cleaner by Yaniv Nizry, which allowed
  JavaScript to pass through.  The cleaner now removes more sneaky "style" content.


4.5.2 (2020-07-09)
==================

Bugs fixed
----------

* ``Cleaner()`` now validates that only known configuration options can be set.

* ``Cleaner.clean_html()`` discarded comments and PIs regardless of the
  corresponding configuration option, if ``remove_unknown_tags`` was set.


4.2.5 (2018-09-09)
==================

Bugs fixed
----------

* Javascript URLs that used URL escaping were not removed by the HTML cleaner.
  Security problem found by Omar Eissa.  (CVE-2018-19787)


4.0.0 (2017-09-17)
==================

Features added
--------------

* The modules ``lxml.builder``, ``lxml.html.diff`` and ``lxml.html.clean``
  are also compiled using Cython in order to speed them up.
