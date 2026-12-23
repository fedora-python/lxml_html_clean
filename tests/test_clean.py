import base64
import gzip
import io
import time
import unittest
import warnings

import lxml.html
from lxml_html_clean import AmbiguousURLWarning, Cleaner, clean_html, LXMLHTMLCleanWarning
from .utils import peak_memory_usage


class CleanerTest(unittest.TestCase):
    def test_allow_tags(self):
        html = """
            <html>
            <head>
            </head>
            <body>
            <p>some text</p>
            <table>
            <tr>
            <td>hello</td><td>world</td>
            </tr>
            <tr>
            <td>hello</td><td>world</td>
            </tr>
            </table>
            <img>
            </body>
            </html>
            """

        html_root = lxml.html.document_fromstring(html)
        cleaner = Cleaner(
            remove_unknown_tags = False,
            allow_tags = ['table', 'tr', 'td'])
        result = cleaner.clean_html(html_root)

        self.assertEqual(12-5+1, len(list(result.iter())))

    def test_allow_and_remove(self):
        with self.assertRaises(ValueError):
            Cleaner(allow_tags=['a'], remove_unknown_tags=True)

    def test_remove_unknown_tags(self):
        html = """<div><bun>lettuce, tomato, veggie patty</bun></div>"""
        clean_html = """<div>lettuce, tomato, veggie patty</div>"""
        cleaner = Cleaner(remove_unknown_tags=True)
        result = cleaner.clean_html(html)
        self.assertEqual(
            result,
            clean_html,
            msg="Unknown tags not removed. Got: %s" % result,
        )

    def test_safe_attrs_included(self):
        html = """<p><span style="color: #00ffff;">Cyan</span></p>"""

        safe_attrs=set(lxml.html.defs.safe_attrs)
        safe_attrs.add('style')

        cleaner = Cleaner(
            safe_attrs_only=True,
            safe_attrs=safe_attrs)
        result = cleaner.clean_html(html)

        self.assertEqual(html, result)

    def test_safe_attrs_excluded(self):
        html = """<p><span style="color: #00ffff;">Cyan</span></p>"""
        expected = """<p><span>Cyan</span></p>"""

        safe_attrs=set()

        cleaner = Cleaner(
            safe_attrs_only=True,
            safe_attrs=safe_attrs)
        result = cleaner.clean_html(html)

        self.assertEqual(expected, result)

    def test_clean_invalid_root_tag(self):
        # only testing that cleaning with invalid root tags works at all
        s = lxml.html.fromstring('parent <invalid tag>child</another>')
        self.assertEqual('parent child', clean_html(s).text_content())

        s = lxml.html.fromstring('<invalid tag>child</another>')
        self.assertEqual('child', clean_html(s).text_content())

    def test_clean_with_comments(self):
        html = """<p><span style="color: #00ffff;">Cy<!-- xx -->an</span><!-- XXX --></p>"""
        s = lxml.html.fragment_fromstring(html)

        self.assertEqual(
            b'<p><span>Cyan</span></p>',
            lxml.html.tostring(clean_html(s)))
        self.assertEqual(
            '<p><span>Cyan</span></p>',
            clean_html(html))

        cleaner = Cleaner(comments=False)
        result = cleaner.clean_html(s)
        self.assertEqual(
            b'<p><span>Cy<!-- xx -->an</span><!-- XXX --></p>',
            lxml.html.tostring(result))
        self.assertEqual(
            '<p><span>Cy<!-- xx -->an</span><!-- XXX --></p>',
            cleaner.clean_html(html))

    def test_sneaky_noscript_in_style(self):
        # This gets parsed as <noscript> -> <style>"...</noscript>..."</style>
        # thus passing the </noscript> through into the output.
        html = '<noscript><style><a title="</noscript><img src=x onerror=alert(1)>">'
        s = lxml.html.fragment_fromstring(html)

        self.assertEqual(
            b'<noscript><style>/* deleted */</style></noscript>',
            lxml.html.tostring(clean_html(s)))

    def test_sneaky_js_in_math_style(self):
        # This gets parsed as <math> -> <style>"..."</style>
        # thus passing any tag/script/whatever content through into the output.
        html = '<math><style><img src=x onerror=alert(1)></style></math>'
        s = lxml.html.fragment_fromstring(html)

        self.assertEqual(
            b'<math><style>/* deleted */</style></math>',
            lxml.html.tostring(clean_html(s)))

    def test_sneaky_js_in_style_comment_math_svg(self):
        for tag in "svg", "math":
            html = f'<{tag}><style>p {{color: red;}}/*<img src onerror=alert(origin)>*/h2 {{color: blue;}}</style></{tag}>'
            s = lxml.html.fragment_fromstring(html)

            expected = f'<{tag}><style>p {{color: red;}}/* deleted */h2 {{color: blue;}}</style></{tag}>'.encode()

            self.assertEqual(
                expected,
                lxml.html.tostring(clean_html(s)))

    def test_sneaky_js_in_style_comment_noscript(self):
        html = '<noscript><style>p {{color: red;}}/*</noscript><img src onerror=alert(origin)>*/h2 {{color: blue;}}</style></noscript>'
        s = lxml.html.fragment_fromstring(html)

        self.assertEqual(
            b'<noscript><style>p {{color: red;}}/* deleted */h2 {{color: blue;}}</style></noscript>',
            lxml.html.tostring(clean_html(s)))

    def test_breakout_comment_in_noscript(self):
        # libxml2 parses the <noscript> body as markup, so this is a single
        # inert comment node.  A browser with scripting enabled treats the
        # body as raw text, closes <noscript> at the </noscript> inside the
        # comment and runs the <img onerror>.  The comment must be dropped
        # even with comments=False.  Reproduces the report follow-up to
        # GHSA-5jfw-gq64-q45f (which only covered <style> text).
        html = ('<noscript><!--</noscript>'
                '<img src=x onerror=alert(1)>--></noscript>')
        cleaner = Cleaner(comments=False)
        self.assertEqual(
            '<noscript></noscript>',
            cleaner.clean_html(html))
        # The default cleaner strips all comments, so it is unaffected.
        self.assertEqual(
            '<noscript></noscript>',
            Cleaner().clean_html(html))

    def test_breakout_comment_in_noscript_case_insensitive(self):
        html = ('<noscript><!--</NoScript>'
                '<img src=x onerror=alert(1)>--></noscript>')
        self.assertEqual(
            '<noscript></noscript>',
            Cleaner(comments=False).clean_html(html))

    def test_breakout_comment_deeply_nested_in_noscript(self):
        # The raw-text element only has to be an ancestor, not the direct
        # parent, of the comment.
        html = ('<noscript><p><span><!--</noscript>'
                '<img src=x onerror=alert(1)>--></span></p></noscript>')
        self.assertEqual(
            '<noscript><p><span></span></p></noscript>',
            Cleaner(comments=False).clean_html(html))

    def test_breakout_comment_in_other_raw_text_ancestors(self):
        # Any raw-text / escapable-raw-text ancestor is a breakout vector.
        # Depending on libxml2's reparenting the wrapper may be dropped, but
        # in every case the dangerous comment (and its <img onerror>) must be
        # gone from the output.
        cleaner = Cleaner(comments=False)
        for tag in ("noscript", "noembed", "iframe", "xmp",
                    "title", "textarea"):
            html = ('<{0}><!--</{0}>'
                    '<img src=x onerror=alert(1)>--></{0}>').format(tag)
            out = cleaner.clean_html(html)
            self.assertNotIn("onerror", out, tag)
            self.assertNotIn("<!--", out, tag)

    def test_benign_comment_with_math_lt_is_kept(self):
        # A comment that merely contains '<' must not be touched.
        html = '<div><!-- note: 1 < 2 --></div>'
        self.assertEqual(
            '<div><!-- note: 1 < 2 --></div>',
            Cleaner(comments=False).clean_html(html))

    def test_benign_commented_out_markup_is_kept(self):
        # Commenting out real markup is a normal use of comments=False and
        # must keep working for non-raw-text containers.
        html = '<div><!-- <b>old</b> --></div>'
        self.assertEqual(
            '<div><!-- <b>old</b> --></div>',
            Cleaner(comments=False).clean_html(html))

    def test_benign_commented_out_end_tag_in_normal_element_is_kept(self):
        # '</div>' inside a comment in a normal (non-raw-text) element is
        # genuinely inert in a browser, so it must not be dropped.
        html = '<div><!-- old: </div> leftover --></div>'
        self.assertEqual(
            '<div><!-- old: </div> leftover --></div>',
            Cleaner(comments=False).clean_html(html))

    def test_breakout_end_tag_outside_raw_text_ancestor_is_kept(self):
        # A '</noscript>' smuggled in a comment that is NOT inside a
        # <noscript> stays an inert comment in a browser (A3 in the report),
        # so we must not over-remove it.
        html = ('<div><!--</noscript>'
                '<img src=x onerror=alert(1)>--></div>')
        self.assertEqual(
            '<div><!--</noscript><img src=x onerror=alert(1)>--></div>',
            Cleaner(comments=False).clean_html(html))

    def test_breakout_comment_still_drops_conditional_comments(self):
        # The existing IE conditional-comment handling must keep working
        # alongside the new breakout check.
        html = '<div><!--[if IE]><script>alert(1)</script><![endif]--></div>'
        self.assertEqual(
            '<div></div>',
            Cleaner(comments=False).clean_html(html))

    def test_foreign_style_comment_opener_and_bang_comment_xss(self):
        # In foreign content (<svg>/<math>), HTML5 parses <style> in Data state,
        # so an HTML comment opener (<!--), markup declaration (<!, <![CDATA[),
        # or bogus comment (<?) inside <style> switches the tokenizer out of
        # normal state and lets a subsequent bang-terminated comment (<!--!>...)
        # or SSI-shaped attribute break out into live markup.
        cleaner = Cleaner(comments=False)
        for tag in ('svg', 'math'):
            for style_body in (
                '/*<!--*/',
                '<!--',
                '/*<!*/',
                '<!',
                '/*<?*/',
                '<?',
                '/*<![CDATA[*/',
                '<![CDATA[',
                'a{content:"<!--"}',
            ):
                html = (f'<{tag}><style>{style_body}</style></{tag}>'
                        '<!--!><img src=x onerror=alert(1)>-->')
                out = cleaner.clean_html(html)
                self.assertNotIn('onerror', out, (tag, style_body))
                self.assertNotIn('<img', out, (tag, style_body))
                self.assertNotIn('<!--', out, (tag, style_body))
                self.assertNotIn('<!', out, (tag, style_body))
                self.assertNotIn('<?', out, (tag, style_body))

        # Benign CSS rules around a flagged CSS comment must be preserved while
        # only the dangerous CSS comment is replaced with /* deleted */.
        out = cleaner.clean_html(
            '<svg><style>p {color: red;}/*<!--*/h2 {color: blue;}</style></svg>')
        self.assertEqual(
            '<svg><style>p {color: red;}/* deleted */h2 {color: blue;}</style></svg>',
            out)

    def test_foreign_style_markup_opener_with_ssi_attribute_default_cleaner(self):
        # Even with the default Cleaner() (comments=True), an unclosed HTML5
        # comment/CDATA/bogus-comment opener in <svg><style> paired with a
        # libxml2 SSI-serialized attribute must not survive.
        for style_body, attr_val in (
            ('/*<!--*/', '<!--x--!><img src=x onerror=alert(1)-->'),
            ('<!--', '<!--x--!><img src=x onerror=alert(1)-->'),
            ('/*<![CDATA[*/', '<!--]]><img src=x onerror=alert(1)-->'),
            ('<![CDATA[', '<!--]]><img src=x onerror=alert(1)-->'),
            ('/*<!*/', '<!--a><img src=x onerror=alert(1)-->'),
            ('/*<?*/', '<!--a><img src=x onerror=alert(1)-->'),
        ):
            html = f'<svg><style>{style_body}</style></svg><p title="{attr_val}">x</p>'
            out = clean_html(html)
            # The style must no longer contain any opener that could swallow
            # into the attribute value when parsed by an HTML5 browser.
            style_part = out.split('</style>')[0]
            self.assertNotIn('<!', style_part, style_body)
            self.assertNotIn('<?', style_part, style_body)

    def test_unsafe_comment_delimiters_dropped_when_comments_kept(self):
        # Comments whose body causes premature termination in HTML5 (leading
        # >, ->, !>, -!>, ---!>, internal --!> or -->, or trailing --!) must
        # be dropped when comments=False, in both HTML and XHTML trees.
        cleaner = Cleaner(comments=False)
        for html in (
            '<div><!--!><img src=x onerror=alert(1)>--></div>',
            '<div><!---!><img src=x onerror=alert(1)>--></div>',
            '<div><!--a--!--></div>',
        ):
            out = cleaner.clean_html(html)
            self.assertNotIn('onerror', out, html)
            self.assertNotIn('<!--', out, html)

        # In XML-parsed XHTML, <!-->...--> and <!--->...--> are valid XML
        # comments that HTML5 immediately terminates as abrupt empty comments.
        for body in (
            '><img src=x onerror=alert(1)>',
            '-><img src=x onerror=alert(1)>',
            '!><img src=x onerror=alert(1)>',
            '-!><img src=x onerror=alert(1)>',
        ):
            xml = f'<div {self.XHTML_NS}><!--{body}--></div>'
            out = self._clean_xhtml(xml, comments=False)
            self.assertNotIn('onerror', out, body)
            self.assertNotIn('<!--', out, body)

        # Programmatic/older-libxml2 comments containing --!> or --> are also
        # dropped by the helper check.
        from lxml_html_clean.clean import _comment_has_unsafe_delimiter
        for text in ('a --!> b', 'a --> b', 'a--!', '---!>x', '--->x'):
            self.assertTrue(_comment_has_unsafe_delimiter(text), text)
        for text in ('', ' normal ', '--- header ---', '----', ' a -> b ', ' ! notice '):
            self.assertFalse(_comment_has_unsafe_delimiter(text), text)

    def test_srcdoc_removed_with_safe_attrs_only_false(self):
        # srcdoc is a whole HTML document rendered in the frame and wins
        # over src, so a whitelisted src does not make it safe.
        html = ('<iframe src="https://www.youtube.com/embed/x" '
                'srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>')
        cleaner = Cleaner(host_whitelist=['www.youtube.com'],
                          safe_attrs_only=False)
        self.assertEqual(
            '<iframe src="https://www.youtube.com/embed/x"></iframe>',
            cleaner.clean_html(html))

    def test_srcdoc_kept_when_javascript_false(self):
        html = '<iframe srcdoc="&lt;b&gt;x&lt;/b&gt;"></iframe>'
        cleaner = Cleaner(javascript=False, embedded=False, frames=False,
                          safe_attrs_only=False)
        self.assertIn('srcdoc', cleaner.clean_html(html))

    def test_svg_animation_javascript_href(self):
        cleaner = Cleaner(safe_attrs_only=False, remove_unknown_tags=False)
        for html in (
            '<svg><a><set attributeName="href" to="javascript:alert(1)">'
            '</set><text>x</text></a></svg>',
            '<svg><a><animate attributeName="href" '
            'values="x;javascript:alert(1)"></animate><text>x</text></a></svg>',
            '<svg><a><animate attributeName="xlink:href" from="x" '
            'by="javascript:alert(1)"></animate><text>x</text></a></svg>',
            '<svg><a><set attributeName=" HREF " to="javascript:alert(1)">'
            '</set><text>x</text></a></svg>',
            # WebKit lets <animateTransform> target href as well.
            '<svg><a href="#"><animateTransform attributeName="href" '
            'type="x" from="javascript:alert(1)//" '
            'to="javascript:alert(1)//"></animateTransform>'
            '<text>x</text></a></svg>',
        ):
            out = cleaner.clean_html(html)
            self.assertNotIn('javascript', out, html)

    def test_svg_animation_all_value_attrs_removed(self):
        html = ('<svg><a><animate attributeName="href" from="javascript:1" '
                'to="javascript:2" by="javascript:3" values="javascript:4">'
                '</animate><text>x</text></a></svg>')
        cleaner = Cleaner(safe_attrs_only=False, remove_unknown_tags=False)
        self.assertEqual(
            '<svg><a><animate attributename="href"></animate>'
            '<text>x</text></a></svg>',
            cleaner.clean_html(html))

    def test_svg_animation_without_attributename(self):
        # Must not raise, with the default Cleaner (which strips
        # attributeName first) or with safe_attrs_only=False.
        for cleaner in (Cleaner(),
                        Cleaner(safe_attrs_only=False,
                                remove_unknown_tags=False)):
            cleaner.clean_html('<svg><animate></animate></svg>')
            cleaner.clean_html('<svg><a><animate attributeName="href" '
                               'to="x"></animate></a></svg>')
            cleaner.clean_html('<svg><set to="x"></set></svg>')

    def test_xhtml_attribute_collisions_and_prefixes(self):
        # XHTML trees are case- and namespace-sensitive, so several
        # attributes can share one normalized name.
        cleaner = Cleaner(host_whitelist=['www.youtube.com'],
                          safe_attrs_only=False, remove_unknown_tags=False)
        for xml in (
            '<div><iframe src="https://www.youtube.com/embed/x" '
            'srcdoc="MARK" SRCDOC=""/></div>',
            '<svg xmlns="http://www.w3.org/2000/svg"><a><set '
            'attributeName="href" attributename="width" '
            'to="javascript:MARK"/></a></svg>',
            '<svg xmlns="http://www.w3.org/2000/svg" '
            'xmlns:q="http://www.w3.org/1999/xlink"><a><set '
            'attributeName="q:href" to="javascript:MARK"/></a></svg>',
        ):
            el = lxml.etree.fromstring(xml, lxml.html.xhtml_parser)
            out = lxml.etree.tostring(cleaner.clean_html(el)).decode()
            self.assertNotIn('MARK', out, xml)

    def test_svg_animation_of_other_attributes_is_kept(self):
        html = ('<svg><rect><animate attributeName="width" from="0" to="10">'
                '</animate></rect></svg>')
        cleaner = Cleaner(safe_attrs_only=False, remove_unknown_tags=False)
        out = cleaner.clean_html(html)
        self.assertIn('from="0"', out)
        self.assertIn('to="10"', out)

    # --- XML-parsed (XHTML) trees keep the original case and namespaces of
    # names, which browsers read case-insensitively after HTML serialization.
    # The cleaner must normalize names before its on*/link/tag comparisons
    # (GHSA-3f64-pc2w-pr3h, which subsumes GHSA-vjxv-5pfx-4p7f). ---

    XHTML_NS = 'xmlns="http://www.w3.org/1999/xhtml"'

    def _clean_xhtml(self, xml, **options):
        element = lxml.etree.fromstring(xml, lxml.html.xhtml_parser)
        Cleaner(**options)(element)
        return lxml.html.tostring(element, encoding='unicode')

    def test_uppercase_event_attribute_removed_in_xhtml(self):
        for name in ('OnError', 'ONERROR', 'OnClick', 'ONTOGGLE'):
            xml = ('<div %s><img src="x" %s="document.title=1"/></div>'
                   % (self.XHTML_NS, name))
            # safe_attrs_only=False is the fixed case; the default Cleaner was
            # already safe (its allow-list drops the attribute).
            for options in ({'safe_attrs_only': False}, {}):
                out = self._clean_xhtml(xml, **options)
                self.assertNotIn(name, out, (name, options))
                self.assertNotIn('document.title', out, (name, options))

    def test_uppercase_and_prefixed_link_attribute_scrubbed_in_xhtml(self):
        out = self._clean_xhtml(
            '<div %s><a HREF="javascript:alert(1)">x</a>'
            '<img SRC="y"/></div>' % self.XHTML_NS,
            safe_attrs_only=False)
        self.assertNotIn('javascript', out)
        self.assertIn('SRC="y"', out)  # harmless link attribute preserved
        # xlink:HREF (upper case, prefixed) on an SVG <a>
        ns = (self.XHTML_NS +
              ' xmlns:xlink="http://www.w3.org/1999/xlink"')
        out = self._clean_xhtml(
            '<svg %s><a xlink:HREF="javascript:alert(1)"><text>x</text>'
            '</a></svg>' % ns,
            safe_attrs_only=False, remove_unknown_tags=False)
        self.assertNotIn('javascript', out)

    def test_uppercase_and_namespaced_script_killed_in_xhtml(self):
        for xml in (
            '<div %s><SCRIPT>alert(1)</SCRIPT></div>' % self.XHTML_NS,
            '<div %s><Script>alert(1)</Script></div>' % self.XHTML_NS,
            '<div %s><script xmlns="http://www.w3.org/2000/svg">'
            'alert(1)</script></div>' % self.XHTML_NS,
        ):
            out = self._clean_xhtml(xml, remove_unknown_tags=False)
            self.assertNotIn('alert(1)', out, xml)
            # default config removes it too
            self.assertNotIn('<SCRIPT', self._clean_xhtml(xml))

    def test_uppercase_removed_tag_unwrapped_in_xhtml(self):
        # FORM is in remove_tags by default; its upper-case spelling must be
        # unwrapped (content kept, tag gone) like the lower-case form.
        out = self._clean_xhtml(
            '<div %s><FORM><p>keep</p></FORM></div>' % self.XHTML_NS)
        self.assertNotIn('FORM', out)
        self.assertIn('keep', out)

    def test_comment_shaped_attribute_breakout_in_noscript(self):
        # Some libxml2 versions serialize a <!-- ... --> attribute value
        # without escaping < and >. Inside <noscript> such a value containing
        # </noscript> breaks out of the element in the browser and runs the
        # following markup, even under the default Cleaner (GHSA-3323-fw74-8g2x).
        handler = "<img src=x onerror='window.x=1'>"
        payload = '<!--</noscript>%s-->' % handler
        for attr, markup in (
            ('title', '<p %s="%s">x</p>'),
            ('alt', '<img %s="%s"/>'),
            ('class', '<div><span %s="%s">y</span></div>'),  # two levels deep
        ):
            html = '<noscript>%s</noscript>' % (markup % (attr, payload))
            # default Cleaner, and with javascript=False (which cannot help,
            # since the browser builds the <img> from attribute text)
            for cleaner in (Cleaner(), Cleaner(javascript=False)):
                out = cleaner.clean_html(html)
                self.assertNotIn('</noscript><img', out, (attr, cleaner))
                self.assertNotIn('onerror', out, (attr, cleaner))

    def test_comment_shaped_attribute_kept_when_inert(self):
        # The same value is inert outside a raw-text element (the browser reads
        # it as ordinary attribute data), so it must be preserved.
        payload = "<!--</noscript><img src=x onerror='window.x=1'>-->"
        out = clean_html('<div><p title="%s">x</p></div>' % payload)
        self.assertIn('onerror', out)  # untouched
        # An ordinary comment-shaped attribute (no raw-text ancestor, no
        # ancestor end tag) must never be dropped, however libxml2 serializes
        # it.
        self.assertIn(
            'note',
            clean_html('<div title="&lt;!-- note --&gt;">x</div>'))
        # A plain attribute inside <noscript> that cannot break out is kept.
        self.assertIn(
            'hello',
            clean_html('<noscript><p title="hello">x</p></noscript>'))

    def test_processing_instruction_breakout_dropped(self):
        # libxml2 writes a PI verbatim as <?target data>, but a browser ends the
        # bogus comment at the first > (or at a raw-text ancestor's end tag), so
        # PI data containing > or </noscript> becomes live markup. With PIs kept
        # (processing_instructions=False) these must be dropped.
        for xml in (
            '<div %s><p>a<?x ><img src=x onerror=alert(1)>?></p></div>'
            % self.XHTML_NS,
            '<div %s><noscript><?x </noscript><img src=x onerror=alert(1)>?>'
            '</noscript></div>' % self.XHTML_NS,
        ):
            out = self._clean_xhtml(xml, processing_instructions=False)
            self.assertNotIn('onerror', out, xml)
            self.assertNotIn('<img', out, xml)

    def test_benign_processing_instruction_kept(self):
        # A PI whose data has no > cannot break out and must be preserved when
        # PIs are kept.
        out = self._clean_xhtml(
            '<div %s><?xml-stylesheet type="text/css"?>x</div>'
            % self.XHTML_NS,
            processing_instructions=False)
        self.assertIn('xml-stylesheet', out)

    def test_namespaced_or_uppercase_style_text_sanitized(self):
        # libxml2 serializes any element whose local name is "style" (any case,
        # any namespace) as raw text, so its content must be sanitized. The
        # style loop matches by local name, not doc.iter('style')
        # (GHSA-3f64 follow-up, also covers GHSA-h92m-gjx3-6mcc).
        payload = '&lt;img src=x onerror=alert(1)&gt;'
        for markup in (
            '<STYLE>%s</STYLE>' % payload,
            '<x:style xmlns:x="urn:x">%s</x:style>' % payload,
            '<svg xmlns="http://www.w3.org/2000/svg"><style>%s</style></svg>'
            % payload,
        ):
            out = self._clean_xhtml('<div %s>%s</div>'
                                    % (self.XHTML_NS, markup),
                                    remove_unknown_tags=False)
            self.assertNotIn('onerror', out, markup)
            self.assertNotIn('<img', out, markup)

    def test_style_child_tail_breakout_in_xhtml(self):
        # In an XML-parsed tree <style> can have children; the text after a
        # child (its tail) was emitted unescaped and could break out of
        # <style> when serialized as HTML (GHSA-gv9m-3q9p-xh36). The default
        # Cleaner must neutralize it for every child kind.
        break_out = '&lt;/style&gt;&lt;img src=x onerror=alert(1)&gt;'
        for kind, child in (
            ('unknown', '<x/>'),
            ('comment', '<!--c-->'),
            ('kept', '<b>x</b>'),
            ('nested', '<b><i/>t</b>'),
            # </style> smuggled in a child's attribute rather than its tail
            ('attribute', '<b title="%s">y</b>' % break_out),
        ):
            tail = '' if kind == 'attribute' else break_out
            xml = ('<div %s><style>a{}%s%s</style></div>'
                   % (self.XHTML_NS, child, tail))
            out = self._clean_xhtml(xml)
            self.assertNotIn('onerror', out, kind)
            self.assertNotIn('<img', out, kind)

    def test_style_without_children_unchanged_in_xhtml(self):
        # A plain <style> (no child elements) must be preserved as before.
        out = self._clean_xhtml(
            '<div %s><style>p {color: red;}</style></div>' % self.XHTML_NS)
        self.assertIn('color: red', out)

    def test_sneaky_import_in_style(self):
        # Prevent "@@importimport" -> "@import" replacement etc.
        style_codes = [
            "@@importimport(extstyle.css)",
            "@ @  import import(extstyle.css)",
            "@ @ importimport(extstyle.css)",
            "@@  import import(extstyle.css)",
            "@ @import import(extstyle.css)",
            "@@importimport()",
            "@@importimport()  ()",
            "@/* ... */import()",
            "@im/* ... */port()",
            "@ @import/* ... */import()",
            "@    /* ... */      import()",
        ]
        for style_code in style_codes:
            html = '<style>%s</style>' % style_code
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                b'<style>/* deleted */</style>',
                cleaned,
                "%s  ->  %s" % (style_code, cleaned))

    def test_import_hidden_between_css_strings(self):
        # A "/*" inside a CSS string literal is not a comment; the escaped
        # @import between two such strings must still be detected and the
        # whole style dropped (GHSA-v9qw-6h72-8f88).
        payloads = [
            '@charset "/*";@\\69mport url("https://attacker.example/x.css");a{content:"*/"}',
            "@charset '/*';@\\49MPORT url('https://attacker.example/x.css');a{content:'*/'}",
            '@charset "/*";@\\000069mport url("https://attacker.example/x.css");a{content:"*/"}',
            # two imports hidden the same way
            'a{content:"/*"}@\\69mport url("u1");@\\69mport url("u2");b{content:"*/"}',
        ]
        for code in payloads:
            html = '<style>%s</style>' % code
            s = lxml.html.fragment_fromstring(html)
            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                b'<style>/* deleted */</style>',
                cleaned,
                "%s  ->  %s" % (code, cleaned))

    def test_import_survives_css_tokenizer_disagreement(self):
        # Matching the CSS tokenizer exactly is fragile; these shapes make the
        # comment scanner and the browser disagree about where a comment is, so
        # _has_sneaky_javascript must fail closed and still drop the escaped
        # @import (GHSA-v9qw follow-up).
        imp = '@\\69mport url("https://attacker.example/x.css")'
        payloads = [
            '@x \\";@y "/*";%s;a{content:"*/"}' % imp,   # backslash-quote outside a string
            '@x url(/*);%s;a{content:"*/"}' % imp,        # unquoted url() token with /*
            '\n{}@charset "/*";%s;a{content:"*/"}' % imp,  # newline-terminated string
        ]
        for code in payloads:
            out = clean_html('<style>%s</style>' % code)
            self.assertNotIn('69mport', out, code)
            self.assertNotIn('@import', out.lower(), code)

    def test_comment_mentioning_scheme_keeps_the_rule(self):
        # A comment that merely mentions a scheme or an (escaped) at-rule must
        # only have the comment deleted, not the whole stylesheet (regression
        # from the earlier fail-closed dual-view).
        out = clean_html('<style>/* inline icons use data: URIs */'
                         ' a{color:red}</style>')
        self.assertIn('color:red', out)
        self.assertIn('/* deleted */', out)
        out = clean_html('<style>a{color:red} /* @\\69mport */</style>')
        self.assertIn('color:red', out)

    def test_benign_at_rules_are_preserved(self):
        # The fail-closed @import check must not nuke ordinary stylesheets.
        for css in ('@media screen{a{color:red}}',
                    '@font-face{font-family:x;src:url(y.woff)}',
                    'a{background:url(/img/x.png)}'):
            out = clean_html('<style>%s</style>' % css)
            self.assertNotIn('/* deleted */', out, css)

    def test_css_string_delimiters_do_not_break_comment_scan(self):
        # A real comment that merely contains a quote character must still be
        # recognised and dropped when it holds tag-like content.
        html = '<style>a{}/* a "quote \' here <img src=x onerror=1> */b{}</style>'
        s = lxml.html.fragment_fromstring(html)
        self.assertEqual(
            b'<style>a{}/* deleted */b{}</style>',
            lxml.html.tostring(clean_html(s)))
        # A benign stylesheet whose string values contain comment delimiters
        # must be preserved unchanged.
        benign = '<style>a{content:"/* not a comment */"}</style>'
        s2 = lxml.html.fragment_fromstring(benign)
        self.assertEqual(
            b'<style>a{content:"/* not a comment */"}</style>',
            lxml.html.tostring(clean_html(s2)))

    def test_sneaky_schemes_in_style(self):
        style_codes = [
            "javasjavascript:cript:",
            "javascriptjavascript::",
            "javascriptjavascript:: :",
            "vbjavascript:cript:",
        ]
        for style_code in style_codes:
            html = '<style>%s</style>' % style_code
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                b'<style>/* deleted */</style>',
                cleaned,
                "%s  ->  %s" % (style_code, cleaned))

    def test_sneaky_urls_in_style(self):
        style_codes = [
            "url(data:image/svg+xml;base64,...)",
            "url(javasjavascript:cript:)",
            "url(javasjavascript:cript: ::)",
            "url(vbjavascript:cript:)",
            "url(vbjavascript:cript: :)",
        ]
        for style_code in style_codes:
            html = '<style>%s</style>' % style_code
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                b'<style>url()</style>',
                cleaned,
                "%s  ->  %s" % (style_code, cleaned))

    def test_svg_data_links(self):
        # Remove SVG images with potentially insecure content.
        svg = b'<svg onload="alert(123)" />'
        gzout = io.BytesIO()
        f = gzip.GzipFile(fileobj=gzout, mode='wb')
        f.write(svg)
        f.close()
        svgz = gzout.getvalue()
        svg_b64 = base64.b64encode(svg).decode('ASCII')
        svgz_b64 = base64.b64encode(svgz).decode('ASCII')
        urls = [
            "data:image/svg+xml;base64," + svg_b64,
            "data:image/svg+xml-compressed;base64," + svgz_b64,
        ]
        for url in urls:
            html = '<img src="%s">' % url
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                b'<img src="">',
                cleaned,
                "%s  ->  %s" % (url, cleaned))

    def test_image_data_links(self):
        data = b'123'
        data_b64 = base64.b64encode(data).decode('ASCII')
        urls = [
            "data:image/jpeg;base64," + data_b64,
            "data:image/apng;base64," + data_b64,
            "data:image/png;base64," + data_b64,
            "data:image/gif;base64," + data_b64,
            "data:image/webp;base64," + data_b64,
            "data:image/bmp;base64," + data_b64,
            "data:image/tiff;base64," + data_b64,
            "data:image/x-icon;base64," + data_b64,
        ]
        for url in urls:
            html = '<img src="%s">' % url
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                html.encode("UTF-8"),
                cleaned,
                "%s  ->  %s" % (url, cleaned))

    def test_image_data_links_in_style(self):
        data = b'123'
        data_b64 = base64.b64encode(data).decode('ASCII')
        urls = [
            "data:image/jpeg;base64," + data_b64,
            "data:image/apng;base64," + data_b64,
            "data:image/png;base64," + data_b64,
            "data:image/gif;base64," + data_b64,
            "data:image/webp;base64," + data_b64,
            "data:image/bmp;base64," + data_b64,
            "data:image/tiff;base64," + data_b64,
            "data:image/x-icon;base64," + data_b64,
        ]
        for url in urls:
            html = '<style> url(%s) </style>' % url
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(clean_html(s))
            self.assertEqual(
                html.encode("UTF-8"),
                cleaned,
                "%s  ->  %s" % (url, cleaned))

    def test_image_data_links_in_inline_style(self):
        safe_attrs = set(lxml.html.defs.safe_attrs)
        safe_attrs.add('style')

        cleaner = Cleaner(
            safe_attrs_only=True,
            safe_attrs=safe_attrs)

        data = b'123'
        data_b64 = base64.b64encode(data).decode('ASCII')
        url = "url(data:image/jpeg;base64,%s)" % data_b64
        styles = [
            "background: %s" % url,
            "background: %s; background-image: %s" % (url, url),
        ]
        for style in styles:
            html = '<div style="%s"></div>' % style
            s = lxml.html.fragment_fromstring(html)

            cleaned = lxml.html.tostring(cleaner.clean_html(s))
            self.assertEqual(
                html.encode("UTF-8"),
                cleaned,
                "%s  ->  %s" % (style, cleaned))

    def test_formaction_attribute_in_button_input(self):
        # The formaction attribute overrides the form's action and should be
        # treated as a malicious link attribute
        html = ('<form id="test"><input type="submit" formaction="javascript:alert(1)"></form>'
        '<button form="test" formaction="javascript:alert(1)">X</button>')
        expected = ('<div><form id="test"><input type="submit" formaction=""></form>'
        '<button form="test" formaction="">X</button></div>')
        cleaner = Cleaner(
            forms=False,
            safe_attrs_only=False,
        )
        self.assertEqual(
            expected,
            cleaner.clean_html(html))

    def test_host_whitelist_slash_type_confusion(self):
        # Regression test: Accidentally passing a string when a 1-tuple was intended
        # creates a host_whitelist of the empty string; a malformed triple-slash
        # URL has an "empty host" according to urlsplit, and `"" in ""` passes.
        # So, don't allow user to accidentally pass a string for host_whitelist.
        html = '<div><iframe src="https:///evil.com/page"></div>'
        with self.assertRaises(TypeError) as exc:
            # If this were the intended `("example.com",)` the expected
            # output would be '<div></div>'
            Cleaner(frames=False, host_whitelist=("example.com")).clean_html(html)

        self.assertEqual(("Expected a collection, got str: host_whitelist='example.com'",), exc.exception.args)

    def test_host_whitelist_valid(self):
        # Frame with valid hostname in src is allowed.
        html = '<div><iframe src="https://example.com/page"></iframe></div>'
        expected = '<div><iframe src="https://example.com/page"></iframe></div>'
        cleaner = Cleaner(frames=False, host_whitelist=["example.com"])
        self.assertEqual(expected, cleaner.clean_html(html))

    def test_host_whitelist_invalid(self):
        html = '<div><iframe src="https://evil.com/page"></iframe></div>'
        expected = '<div></div>'
        cleaner = Cleaner(frames=False, host_whitelist=["example.com"])
        self.assertEqual(expected, cleaner.clean_html(html))

    def test_host_whitelist_sneaky_userinfo(self):
        # Regression test: Don't be fooled by hostname and colon in userinfo.
        html = '<div><iframe src="https://example.com:@evil.com/page"></iframe></div>'
        expected = '<div></div>'
        cleaner = Cleaner(frames=False, host_whitelist=["example.com"])
        self.assertEqual(expected, cleaner.clean_html(html))

    def test_ascii_control_chars_removed(self):
        html = """<a href="java\x1bscript:alert()">Link</a>"""
        expected = """<a href="">Link</a>"""
        cleaner = Cleaner()
        self.assertEqual(expected, cleaner.clean_html(html))

    def test_ascii_control_chars_removed_from_bytes(self):
        html = b"""<a href="java\x1bscript:alert()">Link</a>"""
        expected = b"""<a href="">Link</a>"""
        cleaner = Cleaner()
        self.assertEqual(expected, cleaner.clean_html(html))

    def test_memory_usage_many_elements_with_long_tails(self):
        comment = "<!-- foo bar baz -->\n"
        empty_line = "\t" * 10 + "\n"
        element = comment + empty_line * 10
        content = element * 5_000
        html = f"<html>{content}</html>"

        cleaner = Cleaner()
        mem = peak_memory_usage(cleaner.clean_html, html)

        self.assertTrue(mem < 10, f"Used {mem} MiB memory, expected at most 10 MiB")

    def test_possibly_invalid_url_with_whitelist(self):
        cleaner = Cleaner(host_whitelist=['google.com'])
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            result = cleaner.clean_html(r"<p><iframe src='http://example.com:\@google.com'>  </iframe></p>")
            self.assertGreaterEqual(len(w), 1)
            self.assertIs(w[-1].category, AmbiguousURLWarning)
            self.assertTrue(issubclass(w[-1].category, LXMLHTMLCleanWarning))
            self.assertIn("impossible to parse the hostname", str(w[-1].message))
        self.assertNotIn("google.com", result)
        self.assertNotIn("example.com", result)

    def test_possibly_invalid_url_without_whitelist(self):
        cleaner = Cleaner()
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            result = cleaner.clean_html(r"<p><iframe src='http://example.com:\@google.com'>  </iframe></p>")
            self.assertEqual(len(w), 0)
        self.assertNotIn("google.com", result)
        self.assertNotIn("example.com", result)

    def test_base_tag_removed_with_page_structure(self):
        # Test that <base> tags are removed when page_structure=True (default)
        # This prevents URL hijacking attacks where <base> redirects all relative URLs

        test_cases = [
            # <base> in proper location (inside <head>)
            '<html><head><base href="http://evil.com/"></head><body><a href="page.html">link</a></body></html>',
            # <base> outside <head>
            '<div><base href="http://evil.com/"><a href="page.html">link</a></div>',
            # Multiple <base> tags
            '<base href="http://evil.com/"><div><base href="http://evil2.com/"></div>',
            # <base> with target attribute
            '<base target="_blank"><div>content</div>',
            # <base> at various positions
            '<html><base href="http://evil.com/"><body>test</body></html>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                # Verify <base> tag is completely removed
                self.assertNotIn('base', cleaned.lower())
                self.assertNotIn('evil.com', cleaned)
                self.assertNotIn('evil2.com', cleaned)

    def test_base_tag_kept_when_page_structure_false(self):
        # When page_structure=False and head is not removed, <base> should be kept
        cleaner = Cleaner(page_structure=False)
        html = '<html><head><base href="http://example.com/"></head><body>test</body></html>'
        cleaned = cleaner.clean_html(html)
        self.assertIn('<base href="http://example.com/">', cleaned)

    def test_base_tag_removed_when_head_in_remove_tags(self):
        # Even with page_structure=False, <base> should be removed if head is manually removed
        cleaner = Cleaner(page_structure=False, remove_tags=['head'])
        html = '<html><head><base href="http://evil.com/"></head><body>test</body></html>'
        cleaned = cleaner.clean_html(html)
        self.assertNotIn('base', cleaned.lower())
        self.assertNotIn('evil.com', cleaned)

    def test_base_tag_removed_when_head_in_kill_tags(self):
        # Even with page_structure=False, <base> should be removed if head is in kill_tags
        cleaner = Cleaner(page_structure=False, kill_tags=['head'])
        html = '<html><head><base href="http://evil.com/"></head><body>test</body></html>'
        cleaned = cleaner.clean_html(html)
        self.assertNotIn('base', cleaned.lower())
        self.assertNotIn('evil.com', cleaned)

    def test_unicode_escape_in_style(self):
        # Test that CSS Unicode escapes are properly decoded before security checks
        # This prevents attackers from bypassing filters using escape sequences
        # CSS escape syntax: \HHHHHH where H is a hex digit (1-6 digits)

        # Test inline style attributes (requires safe_attrs_only=False)
        cleaner = Cleaner(safe_attrs_only=False)
        inline_style_cases = [
            # \6a\61\76\61\73\63\72\69\70\74 = "javascript"
            ('<div style="background: url(\\6a\\61\\76\\61\\73\\63\\72\\69\\70\\74:alert(1))">test</div>', '<div>test</div>'),
            # \69 = 'i', so \69mport = "import"
            ('<div style="@\\69mport url(evil.css)">test</div>', '<div>test</div>'),
            # \69 with space after = 'i', space consumed as part of escape
            ('<div style="@\\69 mport url(evil.css)">test</div>', '<div>test</div>'),
            # \65\78\70\72\65\73\73\69\6f\6e = "expression"
            ('<div style="\\65\\78\\70\\72\\65\\73\\73\\69\\6f\\6e(alert(1))">test</div>', '<div>test</div>'),
        ]

        for html, expected in inline_style_cases:
            with self.subTest(html=html):
                cleaned = cleaner.clean_html(html)
                self.assertEqual(expected, cleaned)

        # Test <style> tag content (uses default clean_html)
        style_tag_cases = [
            # Unicode-escaped "javascript:" in url()
            '<style>url(\\6a\\61\\76\\61\\73\\63\\72\\69\\70\\74:alert(1))</style>',
            # Unicode-escaped "javascript:" without url()
            '<style>\\6a\\61\\76\\61\\73\\63\\72\\69\\70\\74:alert(1)</style>',
            # Unicode-escaped "expression"
            '<style>\\65\\78\\70\\72\\65\\73\\73\\69\\6f\\6e(alert(1))</style>',
            # Unicode-escaped @import with 'i'
            '<style>@\\69mport url(evil.css)</style>',
            # Unicode-escaped "data:" scheme
            '<style>url(\\64\\61\\74\\61:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+)</style>',
            # Space after escape is consumed: \69 mport = "import"
            '<style>@\\69 mport url(evil.css)</style>',
            # 6-digit escape: \000069 = 'i'
            '<style>@\\000069mport url(evil.css)</style>',
            # 6-digit escape with space
            '<style>@\\000069 mport url(evil.css)</style>',
        ]

        for html in style_tag_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_unicode_escape_mixed_with_comments(self):
        # Unicode escapes mixed with CSS comments should still be caught
        test_cases = [
            # \69 = 'i' with comment before
            '<style>@/*comment*/\\69mport url(evil.css)</style>',
            # \69 = 'i' with comment after
            '<style>@\\69mport/*comment*/ url(evil.css)</style>',
            # Multiple escapes with comments
            '<style>\\65\\78/*comment*/\\70\\72\\65\\73\\73\\69\\6f\\6e(alert(1))</style>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_unicode_escape_case_insensitive(self):
        # CSS hex escapes should work with both uppercase and lowercase hex digits
        # \69 = 'i', \6D = 'm', etc.
        test_cases = [
            # @import with uppercase hex digits: \69\6D\70\6F\72\74
            '<style>@\\69\\6D\\70\\6F\\72\\74 url(evil.css)</style>',
            # @import with some uppercase
            '<style>@\\69\\6D\\70\\6f\\72\\74 url(evil.css)</style>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_unicode_escape_various_schemes(self):
        # Test Unicode escapes for various malicious schemes
        test_cases = [
            # \76\62\73\63\72\69\70\74 = "vbscript"
            '<style>url(\\76\\62\\73\\63\\72\\69\\70\\74:alert(1))</style>',
            # \6a\73\63\72\69\70\74 = "jscript"
            '<style>url(\\6a\\73\\63\\72\\69\\70\\74:alert(1))</style>',
            # \6c\69\76\65\73\63\72\69\70\74 = "livescript"
            '<style>url(\\6c\\69\\76\\65\\73\\63\\72\\69\\70\\74:alert(1))</style>',
            # \6d\6f\63\68\61 = "mocha"
            '<style>url(\\6d\\6f\\63\\68\\61:alert(1))</style>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_unicode_escape_with_whitespace_variations(self):
        # Test different whitespace characters after Unicode escapes
        cleaner = Cleaner(safe_attrs_only=False)
        test_cases = [
            # Tab after escape
            ('<div style="@\\69\tmport url(evil.css)">test</div>', '<div>test</div>'),
            # Newline after escape (note: actual newline, not \n)
            ('<div style="@\\69\nmport url(evil.css)">test</div>', '<div>test</div>'),
            # Form feed after escape
            ('<div style="@\\69\fmport url(evil.css)">test</div>', '<div>test</div>'),
        ]

        for html, expected in test_cases:
            with self.subTest(html=html):
                cleaned = cleaner.clean_html(html)
                self.assertEqual(expected, cleaned)

    def test_backslash_removal_after_unicode_decode(self):
        # After decoding Unicode escapes, remaining backslashes are removed
        # This ensures double-obfuscation (unicode + backslashes) is caught
        test_cases = [
            # Step 1: \69 → 'i', Step 2: remove \, Result: @import
            '<style>@\\69\\m\\p\\o\\r\\t url(evil.css)</style>',
            # Multiple unicode escapes with backslashes mixed in
            '<style>@\\69\\6d\\p\\6f\\r\\t url(evil.css)</style>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_backslash_obfuscation_without_unicode(self):
        # Test that patterns using ONLY backslash obfuscation (no unicode) are caught
        # Step 1: No unicode escapes, Step 2: remove \, Result: malicious pattern
        test_cases = [
            # @\i\m\p\o\r\t → @import (caught by '@import' check)
            '<style>@\\i\\m\\p\\o\\r\\t url(evil.css)</style>',
            # Can also test combinations that create javascript schemes
            '<style>@\\import url(evil.css)</style>',
        ]

        for html in test_cases:
            with self.subTest(html=html):
                cleaned = clean_html(html)
                self.assertEqual('<div><style>/* deleted */</style></div>', cleaned)

    def test_redos_css_expression(self):
        # ReDoS: expression\s*\(.*?\) with re.S is quadratic when many
        # expression( appear without a closing ).
        many_open = 'expression(' * 10000
        html = f'<style>{many_open}</style><p>x</p>'
        start = time.time()
        clean_html(html)
        self.assertLess(time.time() - start, 2.0, 'CSS expression strip is quadratic')

    def test_css_expression_still_stripped(self):
        # Short expression() bodies must still be stripped.
        result = clean_html('<style>width: expression(alert(1))</style>')
        self.assertNotIn('alert', result)
        # Legitimate CSS is preserved.
        result = clean_html('<style>color: red</style>')
        self.assertIn('color: red', result)
        # Combination of style and expression. Style must be preserved if the
        # expression fits into _replace_css_javascript.
        result = clean_html('<style>color: red; width: expression(alert(1))</style>')
        self.assertNotIn('alert', result)
        self.assertIn('color: red', result)

    def test_css_expression_long_body_dropped(self):
        # expression() with body > 1024 chars is not stripped by the regex
        # but _has_sneaky_javascript() sees the leftover expression( and drops
        # the entire style — fail-closed.
        long_body = 'x' * 1025
        result = clean_html(f'<style>width: expression({long_body})</style>')
        self.assertNotIn('expression', result)

    def test_redos_conditional_comment(self):
        # ReDoS: \[if\s+.*?]\s*> with re.S is quadratic when many
        # [if appear without a closing ]>.
        # Must use fragment_fromstring so lxml preserves the comment node.
        many_if = '[if x' * 15000
        html = f'<!--{many_if}--><p>ok</p>'
        doc = lxml.html.fragment_fromstring(html, create_parent='div')
        cleaner = Cleaner(comments=False)
        start = time.time()
        cleaner.clean_html(doc)
        self.assertLess(time.time() - start, 2.0, 'Conditional comment check is quadratic')

    def test_conditional_comment_still_detected(self):
        # Real conditional comments must still be killed when comments=False.
        # fragment_fromstring is used so lxml preserves the comment nodes.
        cleaner = Cleaner(comments=False)
        cases = [
            '<!--[if IE]>evil<![endif]--><p>ok</p>',
            '<!--[if lt IE 9]>evil<![endif]--><p>ok</p>',
            '<!--[if !IE]>evil<![endif]--><p>ok</p>',
            '<!--[if (gt IE 5)&(lt IE 8)]>evil<![endif]--><p>ok</p>',
            '<!--[IF ie]>evil<![endif]--><p>ok</p>',
            # A ']' inside the condition. The replaced '.*?' under re.S could
            # cross it, so these must still be killed — this is why a bounded
            # '[^\]]{0,2000}' body was rejected: it cannot cross a ']' and
            # would let them through.
            '<!--[if a]b]>evil<![endif]--><p>ok</p>',
            '<!--[if x]]>evil<![endif]--><p>ok</p>',
        ]
        for html in cases:
            with self.subTest(html=html):
                doc = lxml.html.fragment_fromstring(html, create_parent='div')
                result = lxml.html.tostring(cleaner.clean_html(doc)).decode()
                self.assertNotIn('evil', result)

    def test_redos_css_comments(self):
        # ReDoS: /\*.*?\*/ with re.S is quadratic when many /* appear without */.
        # Reachable with default config via <style> element content.
        many_open = '/* ' * 15000
        html = f'<style>{many_open}</style><p>x</p>'
        start = time.time()
        clean_html(html)
        self.assertLess(time.time() - start, 2.0, 'CSS comment strip is quadratic')

    def test_quadratic_drop_tag_removal(self):
        # Unwrapping removed/unknown tags called drop_tag() once per element,
        # which is O(n^2) in the number of siblings (GHSA-p56g-5pvh-xcj2).
        for unit in ('<form></form>', '<x></x>', '<blink>a</blink>'):
            html = unit * 40000
            start = time.time()
            clean_html(html)
            self.assertLess(time.time() - start, 2.0,
                            'tag removal is quadratic for %r' % unit)

    def test_bulk_removal_preserves_host_whitelist(self):
        # The linear bulk removal must still honor allow_element: a whitelisted
        # embedded element is kept, a non-whitelisted one of the same tag is
        # removed.
        cleaner = Cleaner(host_whitelist=['good.example'])
        out = cleaner.clean_html(
            '<div><iframe src="https://good.example/a"></iframe>'
            '<iframe src="https://evil.example/b"></iframe></div>')
        self.assertIn('good.example/a', out)
        self.assertNotIn('evil.example', out)

    def test_host_whitelist_removal_is_linear(self):
        # Non-whitelisted elements must not fall back to per-element drop_tree,
        # which was quadratic with host_whitelist set (GHSA-p56g follow-up).
        # The elements carry tail text ("x"), which is what made per-element
        # drop_tree() quadratic (it rebuilds parent.text each time).
        cleaner = Cleaner(host_whitelist=['good.example'])
        html = ('<div>'
                + '<iframe src="https://evil.example/x"></iframe>x' * 40000
                + '</div>')
        start = time.time()
        cleaner.clean_html(html)
        self.assertLess(time.time() - start, 2.0,
                        'host_whitelist removal is quadratic')

    def test_kill_with_tail_text_is_linear(self):
        # drop_tree() is O(1) only without a tail; with tail text and no
        # previous sibling it rebuilds parent.text, so a per-element loop is
        # quadratic in the default config. Kill must be batched (GHSA-p56g
        # follow-up). Each killed element below carries a tail ("x").
        for unit in ('<script></script>x',       # kill via scripts=True
                     '<input>x',                  # kill via forms=True
                     '<!--c-->x',                 # kill via comments=True
                     '<style type="text/javascript"></style>x',  # style-js loop
                     '<link rel="stylesheet">x',  # link loop
                     '<param>x'):                 # stray-param loop
            html = '<div>' + unit * 40000 + '</div>'
            start = time.time()
            clean_html(html)
            self.assertLess(time.time() - start, 2.0,
                            'kill is quadratic for %r' % unit)

    def test_nested_kill_elements_do_not_crash(self):
        # A killed element nested in another killed element must not crash the
        # removal (the detached-node case behind GHSA-4qrv-ph4h-32cc).
        for html in ('<form><input><button><script>x</script></button></form>',
                     '<textarea><script>x</script></textarea>',
                     '<applet><applet>x</applet></applet>'):
            out = clean_html(html)
            self.assertNotIn('<script', out, html)

    def test_allow_element_subclass_sparing_is_honored(self):
        # Only rejected elements are removed, so a subclass that spares an
        # element via allow_element keeps it, as 0.4.7 did (GHSA-p56g follow-up).
        class Keep(Cleaner):
            def allow_element(self, el):
                if el.tag == 'blink' and el.get('class') == 'keep':
                    return True
                return super().allow_element(el)

        out = Keep().clean_html(
            '<div><blink class="keep">A</blink><blink>B</blink></div>')
        self.assertIn('<blink class="keep">A</blink>', out)
        self.assertNotIn('>B</blink>', out)  # the un-spared blink was unwrapped
        self.assertIn('B', out)              # its content kept

    def test_redos_sneaky_css_comment_replacement(self):
        # Quadratic: _remove_sneaky_css_comments() used str.replace() per
        # flagged comment, each scanning/copying the whole stylesheet, so a
        # <style> with many distinct dangerous comments was O(n^2)
        # (GHSA-gmqm-frhc-gchq / GHSA-g79m-65xp-2gf2).
        comments = ''.join('/*<img onerror=%d>*/' % i for i in range(40000))
        html = f'<style>{comments}</style>'
        start = time.time()
        result = clean_html(html)
        self.assertLess(time.time() - start, 2.0,
                        'sneaky CSS comment replacement is quadratic')
        self.assertNotIn('onerror', result)

    def test_css_comments_dangerous_content_still_caught(self):
        # Dangerous content inside CSS comments must still be detected.
        cases = [
            '<style>p {color: red;}/*<img src onerror=alert(1)>*/h2 {color: blue;}</style>',
            '<style>/* javascript:evil */</style>',
        ]
        for html in cases:
            with self.subTest(html=html):
                result = clean_html(html)
                self.assertNotIn('alert', result)
                self.assertNotIn('javascript', result)

    def test_css_comments_safe_content_preserved(self):
        # Ordinary CSS with comments must survive unchanged.
        result = clean_html('<style>/* safe comment */ p { color: red; }</style>')
        self.assertIn('color: red', result)

    def test_redos_image_dataurl_via_href(self):
        # ReDoS: data:image/(.+?);base64, is quadratic when many 'data:image/'
        # appear without ';base64,'. Reachable with default config via any link
        # attribute (_remove_javascript_link -> _has_javascript_scheme).
        payload = 'data:image/' * 15000
        html = f'<a href="{payload}">x</a>'
        start = time.time()
        clean_html(html)
        self.assertLess(time.time() - start, 2.0, 'image data-url scan is quadratic')

    def test_redos_image_dataurl_via_style_element(self):
        # Same ReDoS reachable via <style> content (_has_sneaky_javascript).
        payload = 'data:image/' * 15000
        html = f'<style>a{{background:{payload}}}</style>'
        start = time.time()
        clean_html(html)
        self.assertLess(time.time() - start, 2.0, 'image data-url scan is quadratic')

    def test_image_dataurl_svg_still_detected(self):
        # The bounded regex must still flag unsafe svg/xml image data-urls
        # and still accept ordinary raster image data-urls.
        from lxml_html_clean.clean import _has_javascript_scheme
        self.assertTrue(_has_javascript_scheme('data:image/svg+xml;base64,PHN2Zz4='))
        self.assertFalse(_has_javascript_scheme('data:image/png;base64,AAAA'))

    def test_autolink_many_links_not_quadratic(self):
        # _link_text() re-searched and re-sliced the remaining text for every
        # link, so autolinking a text with many links was quadratic
        # (GHSA-v93c-8m8x-93pv).
        from lxml_html_clean import autolink_html
        html = '<p>%s</p>' % ' '.join('http://a%d.test/' % i for i in range(20000))
        start = time.time()
        result = autolink_html(html)
        self.assertLess(time.time() - start, 2.0, 'autolink is quadratic')
        self.assertEqual(result.count('<a href='), 20000)

    def test_autolink_avoided_hosts_not_rescanned(self):
        # Matches skipped because of avoid_hosts must not be searched again
        # each time a link from another regex is found before them.
        from lxml_html_clean import autolink_html
        html = '<p>%s http://real.test/</p>' % ' '.join(
            'http://localhost/ mailto:a@b.cd' for _ in range(5000))
        start = time.time()
        result = autolink_html(html)
        self.assertLess(time.time() - start, 2.0, 'autolink rescans avoided hosts')
        self.assertEqual(result.count('<a href="mailto:a@b.cd">'), 5000)
        self.assertIn('<a href="http://real.test/">', result)
        self.assertNotIn('<a href="http://localhost/">', result)

    def test_word_break_many_long_words_not_quadratic(self):
        # _break_text() called text.replace() once per long word, rescanning
        # the whole text each time, so many long words were quadratic.
        from lxml_html_clean import word_break_html
        html = '<p>%s</p>' % ' '.join('x' * 50 + str(i) for i in range(20000))
        start = time.time()
        result = word_break_html(html)
        self.assertLess(time.time() - start, 2.0, 'word_break is quadratic')
        self.assertEqual(result.count('\u200b'), 20000)

    def test_word_break_output(self):
        from lxml_html_clean.clean import _break_text, _insert_break
        self.assertEqual(
            _break_text('short ' + 'a' * 45 + ' http://example.com/' + 'b' * 40 + ' end', 40, '|'),
            'short ' + 'a' * 40 + '|aaaaa http://example.com/' + 'b' * 21 + '|' + 'b' * 19 + ' end')
        self.assertEqual(
            _insert_break('a' * 35 + '/' + 'b' * 35 + '/' + 'c' * 20 + '/' + 'd' * 30, 40, '|'),
            'a' * 35 + '/|' + 'b' * 35 + '/|' + 'c' * 20 + '/' + 'd' * 19 + '|' + 'd' * 11)

    def test_autolink_output(self):
        from lxml_html_clean import autolink_html
        self.assertEqual(
            autolink_html('<p>see http://localhost/ and mailto:a@b.cd, then http://x.test/p. '
                          'and http://example.com/ or http://y.test/</p>'),
            '<p>see http://localhost/ and <a href="mailto:a@b.cd">a@b.cd</a>, then '
            '<a href="http://x.test/p">http://x.test/p</a>. and http://example.com/ or '
            '<a href="http://y.test/">http://y.test/</a></p>')
