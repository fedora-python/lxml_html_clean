# cython: language_level=3str

"""A cleanup tool for HTML.

Removes unwanted tags and content.  See the `Cleaner` class for
details.
"""

import copy
import re
from collections import defaultdict, deque
from urllib.parse import urlsplit, unquote_plus
import warnings

from lxml import etree
from lxml.html import defs
from lxml.html import fromstring as lxml_fromstring, XHTML_NAMESPACE
from lxml.html import xhtml_to_html, _transform_result


__all__ = ['clean_html', 'clean', 'Cleaner', 'autolink', 'autolink_html',
           'word_break', 'word_break_html', 'LXMLHTMLCleanWarning', 'AmbiguousURLWarning']

# Look at http://code.sixapart.com/trac/livejournal/browser/trunk/cgi-bin/cleanhtml.pl
#   Particularly the CSS cleaning; most of the tag cleaning is integrated now
# I have multiple kinds of schemes searched; but should schemes be
#   whitelisted instead?
# max height?
# remove images?  Also in CSS?  background attribute?
# Some way to whitelist object, iframe, etc (e.g., if you want to
#   allow *just* embedded YouTube movies)
# Log what was deleted and why?
# style="behavior: ..." might be bad in IE?
# Should we have something for just <meta http-equiv>?  That's the worst of the
#   metas.
# UTF-7 detections?  Example:
#     <HEAD><META HTTP-EQUIV="CONTENT-TYPE" CONTENT="text/html; charset=UTF-7"> </HEAD>+ADw-SCRIPT+AD4-alert('XSS');+ADw-/SCRIPT+AD4-
#   you don't always have to have the charset set, if the page has no charset
#   and there's UTF7-like code in it.
# Look at these tests: http://htmlpurifier.org/live/smoketests/xssAttacks.php


# This is an IE-specific construct you can have in a stylesheet to
# run some Javascript:
_replace_css_javascript = re.compile(
    r'expression\s*\(.{0,1024}?\)', re.S|re.I).sub

# Do I have to worry about @\nimport?
_replace_css_import = re.compile(
    r'@\s*import', re.I).sub

_looks_like_tag_content = re.compile(
    r'</?[a-zA-Z]+|\son[a-zA-Z]+\s*=|<[!?]|--!?>',
    (re.ASCII)).search

# All kinds of schemes besides just javascript: that can cause
# execution:
_find_image_dataurls = re.compile(
    r'data:image/(.{1,255}?);base64,', re.I).findall
_possibly_malicious_schemes = re.compile(
    r'(javascript|jscript|livescript|vbscript|data|about|mocha):',
    re.I).findall
# SVG images can contain script content
_is_unsafe_image_type = re.compile(r"(xml|svg)", re.I).search

def _has_javascript_scheme(s):
    safe_image_urls = 0
    for image_type in _find_image_dataurls(s):
        if _is_unsafe_image_type(image_type):
            return True
        safe_image_urls += 1
    return len(_possibly_malicious_schemes(s)) > safe_image_urls

_substitute_whitespace = re.compile(r'[\s\x00-\x08\x0B\x0C\x0E-\x19]+').sub

# FIXME: check against: http://msdn2.microsoft.com/en-us/library/ms537512.aspx
# Single pattern r'\[if\s+.*?]\s*>' is quadratic: every '[if' in
# the text starts a lazy scan to the end looking for ']>'. Only the boolean
# result is used, so two cheap linear searches decide it instead.
_conditional_comment_open_re = re.compile(r'\[if\s', re.I)
_conditional_comment_close_re = re.compile(r'](?=\s*>)')


def _has_conditional_comment(text):
    opening = _conditional_comment_open_re.search(text)
    if opening is None:
        return False
    return _conditional_comment_close_re.search(text, opening.end()) is not None


# HTML elements whose content a browser parses as raw text (or escapable
# raw text) instead of markup.  Inside them ``<!--`` is literal text and an
# end tag such as ``</noscript>`` closes the element, so a comment that
# libxml2 preserved inside one of these can "break out" of it and introduce
# live markup once the cleaned output is rendered by a browser.  This is the
# same parser differential as GHSA-5jfw-gq64-q45f (which was only addressed
# for ``<style>`` text).
_breakout_raw_text_elements = frozenset((
    'noscript', 'noembed', 'noframes', 'iframe', 'xmp',
    'title', 'textarea', 'style', 'script', 'plaintext',
))

_find_end_tag_names = re.compile(r'</([a-zA-Z][a-zA-Z0-9:_-]*)').findall


def _comment_has_unsafe_delimiter(text):
    """Return True if comment ``text`` contains a delimiter that causes an
    HTML5 browser to terminate a comment differently from libxml2.

    When serialized as ``<!--{text}-->``, WHATWG HTML5 prematurely closes the
    comment in several cases that libxml2 accepts as ordinary comment text:

    * Abrupt closing of an empty comment: ``<!-->...-->`` or ``<!---...>``
      (e.g. from XML/XHTML parsing or programmatic construction), where
      ``text`` starts with ``>`` or ``->``.
    * Bang-terminated or repeated-dash closing: ``--!>`` (or ``-->``) inside
      ``text``, or a leading ``!>`` / ``-!>`` / ``---!>`` (where the opening
      ``<!--`` combined with the leading characters forms ``--!>`` inside an
      unclosed outer comment context, or ``<!--...--!>``).
    * A trailing ``--!`` (which serializes as ``--!-->`` / adjacent ``--!>``).

    A leading ``!>`` or ``-!>`` is inert in a standalone comment (HTML5 only
    closes on ``--!>`` once the comment has seen ``--``), but it is kept in the
    unsafe set because such a comment only ever matters when an outer ``<!--``
    opener (e.g. smuggled into ``<svg><style>``) has already put the tokenizer
    into the comment state, where ``<!--!>`` does close. Dropping it is defense
    in depth.
    """
    if not text:
        return False
    if '--!>' in text or '-->' in text or text.endswith('--!'):
        return True
    stripped = text.lstrip('-')
    return stripped.startswith('>') or stripped.startswith('!>')


def _comment_breaks_out_of_raw_text_ancestor(el):
    """Return True if comment ``el`` contains an end tag that would close a
    raw-text ancestor element when rendered by a browser.

    libxml2 parses the content of elements like ``<noscript>`` as markup, so
    ``<!--</noscript><img src=x onerror=...>-->`` becomes a single, seemingly
    inert comment node.  A browser with scripting enabled instead treats the
    ``<noscript>`` body as raw text, closes it at the literal ``</noscript>``
    inside the comment and then runs the following markup.  Such comments must
    be dropped even when comments are otherwise kept.
    """
    text = el.text
    if not text or '</' not in text:
        return False
    end_tags = {name.lower() for name in _find_end_tag_names(text)}
    if not end_tags:
        return False
    parent = el.getparent()
    while parent is not None:
        tag = parent.tag
        if isinstance(tag, str):
            tag = tag.lower()
            if tag in _breakout_raw_text_elements and tag in end_tags:
                return True
        parent = parent.getparent()
    return False


def _remove_attrs_breaking_out_of_raw_text_ancestor(doc):
    """Drop attributes whose value could close a raw-text ancestor element.

    Some libxml2 versions serialize an attribute value shaped like
    ``<!-- ... -->`` without escaping ``<`` and ``>`` (an HTML "server side
    include" special case).  If such a value sits on an element inside a
    raw-text element like ``<noscript>`` and contains a literal
    ``</noscript>``, a scripting-enabled browser closes the ``<noscript>`` at
    that point and runs whatever markup follows -- even though libxml2 (and the
    cleaner) only ever saw an attribute value.  Remove any attribute that could
    break out this way, independently of the libxml2 version in use.

    Walks the tree once, keeping a stack of the raw-text elements currently
    open, so the cost stays linear.
    """
    open_raw_text = []  # lower-case tag names of raw-text ancestors in scope
    for action, el in etree.iterwalk(doc, events=('start', 'end')):
        tag = el.tag
        ltag = tag.lower() if isinstance(tag, str) else None
        if action == 'start':
            # An element's own attributes are serialized in its start tag,
            # before the raw-text content begins, so only a raw-text *ancestor*
            # (not the element itself) enables a break-out -- hence this runs
            # before the element is pushed onto the stack below.
            if open_raw_text and el.attrib:
                ancestors = set(open_raw_text)
                for aname in list(el.attrib.keys()):
                    value = el.attrib[aname]
                    if '</' not in value:
                        continue
                    end_tags = {name.lower()
                                for name in _find_end_tag_names(value)}
                    if end_tags & ancestors:
                        del el.attrib[aname]
            if ltag in _breakout_raw_text_elements:
                open_raw_text.append(ltag)
        elif ltag in _breakout_raw_text_elements:
            open_raw_text.pop()


def _remove_breakout_processing_instructions(doc):
    """Drop processing instructions that would break out when serialized to HTML.

    libxml2 writes a PI verbatim as ``<?target data>``, but a browser renders
    ``<?...>`` as a *bogus comment* that ends at the first ``>`` -- or, inside a
    raw-text element such as ``<noscript>``, at the ancestor's end tag -- so any
    PI whose data contains ``>`` (or an end tag that closes a raw-text ancestor)
    turns the rest into live markup.  In an XML-parsed (XHTML) tree such PI data
    survives, so drop these PIs.  Only relevant when PIs are otherwise kept
    (``processing_instructions=False``); by default PIs are removed entirely.
    """
    bad = [el for el in doc.iter(etree.ProcessingInstruction)
           if '>' in (el.text or '')
           or _comment_breaks_out_of_raw_text_ancestor(el)]
    for el in bad:
        el.drop_tree()


# SVG animation elements can set another attribute at runtime.  When the
# target is a link attribute, their value attributes carry a URL that
# rewrite_links() never sees (they are not in defs.link_attrs).
_svg_animation_tags = frozenset(('set', 'animate', 'animatetransform'))
_svg_animation_value_attrs = frozenset(('to', 'from', 'by', 'values'))


def _local_name(name):
    """'{ns}href', 'xlink:href', 'q:HREF' -> 'href'.

    Non-string tags (``etree.Comment`` / ``etree.ProcessingInstruction``, which
    lxml uses as the ``.tag`` of comment and PI nodes) are returned unchanged.
    """
    if not isinstance(name, str):
        return name
    return name.rsplit('}', 1)[-1].rsplit(':', 1)[-1].lower()


def _iter_by_local_name(doc, name):
    """All elements whose local name (lower-cased, namespace- and prefix-free)
    equals ``name``.

    Returned as a list so the caller can mutate the tree while iterating.
    """
    return [el for el in doc.iter(etree.Element) if _local_name(el.tag) == name]


# Local (lower-case, namespace- and prefix-free) names of the link-bearing
# attributes.  ``rewrite_links`` only visits the lower-case spellings in
# ``defs.link_attrs``; in an XML-parsed (XHTML) tree, attribute names keep
# their original case, so ``HREF`` or ``xlink:HREF`` would never be scrubbed.
_link_attr_local_names = frozenset(_local_name(name) for name in defs.link_attrs)


# Private marker tags (in an internal namespace that cannot appear in parsed
# HTML/XHTML) used to batch-remove a collected set of elements with a single
# strip_elements()/strip_tags() call.
_KILL_MARKER = '{https://lxml.de/lxml_html_clean/internal}kill'
_UNWRAP_MARKER = '{https://lxml.de/lxml_html_clean/internal}unwrap'


def _bulk_drop(doc, elements, marker, strip, **kwargs):
    """Remove exactly ``elements`` from ``doc`` in one linear pass.

    Each element is renamed to a private ``marker`` tag and then a single
    ``strip`` call (``etree.strip_elements`` for kill / ``etree.strip_tags``
    for unwrap) removes them all.  This is linear in the number of elements,
    avoids the per-element ``drop_tree``/``drop_tag`` cost (which is quadratic
    in the sibling count), and -- because only the collected elements are
    renamed -- removes exactly the elements that were selected, honouring any
    ``allow_element`` decision (including from a subclass).

    Comment and PI nodes cannot be renamed (their ``.tag`` is a callable), so
    their function tag is passed to ``strip`` directly; the set of such nodes is
    always "all of them" here, which is what their presence in the list means.
    """
    names = set()
    for el in elements:
        if isinstance(el.tag, str):
            el.tag = marker
            names.add(marker)
        else:
            names.add(el.tag)
    if names:
        strip(doc, *names, **kwargs)


def _remove_attrs_that_bypass_link_cleaning(doc):
    """Remove script-bearing attributes that ``rewrite_links`` cannot clean.

    ``rewrite_links`` only visits attributes listed in
    ``lxml.html.defs.link_attrs``, so these two script vectors would
    otherwise survive ``safe_attrs_only=False``:

    * ``srcdoc`` on ``<iframe>`` holds a whole HTML document that the browser
      renders inside the frame, and it takes priority over ``src`` -- so a
      whitelisted ``src`` does not make it safe. It is removed from every
      element.
    * ``to``/``from``/``by``/``values`` on ``<set>``/``<animate>``/
      ``<animateTransform>`` whose ``attributeName`` is ``href`` (or
      ``xlink:href``) set a URL on the enclosing SVG ``<a>`` at runtime.
      They are dropped rather than scheme-checked because ``values`` is a
      ``;``-separated list, so a check on the whole string would miss
      individual items.

    Attribute and tag names are matched case-insensitively and without any
    namespace or prefix, and every match on an element is handled. XHTML
    trees distinguish ``srcdoc`` from ``SRCDOC`` and may carry a second
    ``attributeName``; neither can hide a dangerous attribute.
    """
    for el in doc.iter(etree.Element):
        attrib = el.attrib
        for aname in attrib.keys():
            if _local_name(aname) == 'srcdoc':
                del attrib[aname]
        if _local_name(el.tag) not in _svg_animation_tags:
            continue
        animates_href = any(
            _local_name(attrib[aname].strip()) == 'href'
            for aname in attrib.keys()
            if _local_name(aname) == 'attributename')
        if animates_href:
            for aname in attrib.keys():
                if _local_name(aname) in _svg_animation_value_attrs:
                    del attrib[aname]


def _style_text_content(el):
    """Return all text inside a ``<style>`` element, flattening child elements.

    An HTML ``<style>`` is a raw-text element and cannot contain child
    elements, but an XML-parsed (XHTML) tree can.  When such a tree is
    serialized as HTML, the text after a child (its ``tail``) is written
    verbatim inside ``<style>``, so content such as
    ``</style><img src=x onerror=...>`` would leave the element and run in the
    browser.  Collapsing the element to the concatenation of all of its text
    lets the normal CSS sanitization see and neutralize it; child elements
    (where ``</style>`` could also hide in a tag or attribute) are dropped.
    """
    parts = [el.text or '']
    for child in el:
        if isinstance(child.tag, str):  # skip comment/PI bodies, keep tails
            parts.append(_style_text_content(child))
        parts.append(child.tail or '')
    return ''.join(parts)


# Matches the next CSS comment opener or string-literal delimiter.  Used to
# scan for comments while skipping over string literals, because ``/*`` inside
# a CSS string (e.g. ``content:"/*"``) is not a comment -- a browser does not
# start a comment there, so neither may we, or an ``@import`` hidden between
# two such strings slips past the filter.
_css_comment_or_string_re = re.compile(r'/\*|"|\'')


def _iter_css_comment_spans(style):
    """Yield ``(start, end)`` index pairs for each real CSS ``/* */`` comment.

    A ``/*`` that appears inside a string literal is skipped, matching how a
    browser tokenizes CSS.  Runs in O(n): the regex jumps between the few
    interesting characters and the only per-character work is inside string
    literals.
    """
    pos = 0
    n = len(style)
    while True:
        match = _css_comment_or_string_re.search(style, pos)
        if match is None:
            return
        token = match.group()
        start = match.start()
        if token == '/*':
            end = style.find('*/', start + 2)
            if end == -1:
                yield (start, n)  # unclosed comment runs to the end
                return
            yield (start, end + 2)
            pos = end + 2
        else:
            # Skip over the string literal (token is its opening quote).
            i = start + 1
            while i < n:
                char = style[i]
                if char == '\\':
                    i += 2  # escaped character, including an escaped quote
                    continue
                if char == token:
                    i += 1
                    break
                i += 1
            pos = i


def _remove_css_comments(style):
    """Remove CSS /* ... */ comments in O(n) time, preserving string literals."""
    parts = []
    pos = 0
    for start, end in _iter_css_comment_spans(style):
        parts.append(style[pos:start])
        pos = end
    parts.append(style[pos:])
    return ''.join(parts)


_find_styled_elements = etree.XPath(
    "descendant-or-self::*[@style]")

_find_external_links = etree.XPath(
    ("descendant-or-self::a  [normalize-space(@href) and substring(normalize-space(@href),1,1) != '#'] |"
     "descendant-or-self::x:a[normalize-space(@href) and substring(normalize-space(@href),1,1) != '#']"),
    namespaces={'x':XHTML_NAMESPACE})

# Regex to remove all ASCII control characters (00-1F,7F) except:
# - 09 - Horizontal tab
# - 0A - Line Feed
# - 0B - Vertical tab
# - 0D - Carriage Return
_ascii_control_characters_str = re.compile("[\x00-\x08\x0C\x0E-\x1F\x7F]")
_ascii_control_characters_bytes = re.compile(b"[\x00-\x08\x0C\x0E-\x1F\x7F]")


def fromstring(data):
    """
    Enhanced fromstring function that removes ASCII control chars
    before passing the input to the original lxml.html.fromstring.
    """
    if isinstance(data, bytes):
        return lxml_fromstring(_ascii_control_characters_bytes.sub(b"", data))
    else:
        return lxml_fromstring(_ascii_control_characters_str.sub("", data))


# This regular expression is inspired by the one in urllib3.
_URI_RE = re.compile(
    r"^(?:(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*[a-zA-Z0-9]):)?"
    r"(?://(?P<authority>[^\\/?#]*))?"
    r"(?P<path>[^?#]*)"
    r"(?:\?(?P<query_string>[^#]*))?"
    r"(?:#(?P<fragment>.*))?$",
    re.UNICODE,
)


def _get_authority_from_url(url):
    match = _URI_RE.match(url)
    if match:
        return match.group("authority")
    else:
        return None


class LXMLHTMLCleanWarning(Warning):
    pass


class AmbiguousURLWarning(LXMLHTMLCleanWarning):
    pass


class Cleaner:
    """
    Instances cleans the document of each of the possible offending
    elements.  The cleaning is controlled by attributes; you can
    override attributes in a subclass, or set them in the constructor.

    ``scripts``:
        Removes any ``<script>`` tags.

    ``javascript``:
        Removes any Javascript, like an ``onclick`` attribute. Also removes stylesheets
        as they could contain Javascript.

    ``comments``:
        Removes any comments.

    ``style``:
        Removes any style tags.

    ``inline_style``
        Removes any style attributes.  Defaults to the value of the ``style`` option.

    ``links``:
        Removes any ``<link>`` tags

    ``meta``:
        Removes any ``<meta>`` tags

    ``page_structure``:
        Structural parts of a page: ``<head>``, ``<html>``, ``<title>``.

    ``processing_instructions``:
        Removes any processing instructions.

    ``embedded``:
        Removes any embedded objects (flash, iframes)

    ``frames``:
        Removes any frame-related tags

    ``forms``:
        Removes any form tags

    ``annoying_tags``:
        Tags that aren't *wrong*, but are annoying.  ``<blink>`` and ``<marquee>``

    ``remove_tags``:
        A list of tags to remove.  Only the tags will be removed,
        their content will get pulled up into the parent tag.

    ``kill_tags``:
        A list of tags to kill.  Killing also removes the tag's content,
        i.e. the whole subtree, not just the tag itself.

    ``allow_tags``:
        A list of tags to include (default include all).

    ``remove_unknown_tags``:
        Remove any tags that aren't standard parts of HTML.

    ``safe_attrs_only``:
        If true, only include 'safe' attributes (specifically the list
        from the feedparser HTML sanitisation web site).

    ``safe_attrs``:
        A set of attribute names to override the default list of attributes
        considered 'safe' (when safe_attrs_only=True).

    ``add_nofollow``:
        If true, then any <a> tags will have ``rel="nofollow"`` added to them.

    ``host_whitelist``:
        A list or set of hosts that you can use for embedded content
        (for content like ``<object>``, ``<link rel="stylesheet">``, etc).
        You can also implement/override the method
        ``allow_embedded_url(el, url)`` or ``allow_element(el)`` to
        implement more complex rules for what can be embedded.
        Anything that passes this test will be shown, regardless of
        the value of (for instance) ``embedded``.

        Note that this parameter might not work as intended if you do not
        make the links absolute before doing the cleaning.

        Note that you may also need to set ``whitelist_tags``.

        Note that URLs are parsed via functions from ``urllib.parse`` and
        no input validation is performed.

    ``whitelist_tags``:
        A set of tags that can be included with ``host_whitelist``.
        The default is ``iframe`` and ``embed``; you may wish to
        include other tags like ``script``, or you may want to
        implement ``allow_embedded_url`` for more control.  Set to None to
        include all tags.

    This modifies the document *in place*.
    """

    scripts = True
    javascript = True
    comments = True
    style = False
    inline_style = None
    links = True
    meta = True
    page_structure = True
    processing_instructions = True
    embedded = True
    frames = True
    forms = True
    annoying_tags = True
    remove_tags = ()
    allow_tags = ()
    kill_tags = ()
    remove_unknown_tags = True
    safe_attrs_only = True
    safe_attrs = defs.safe_attrs
    add_nofollow = False
    host_whitelist = ()
    whitelist_tags = {'iframe', 'embed'}

    def __init__(self, **kw):
        not_an_attribute = object()
        for name, value in kw.items():
            default = getattr(self, name, not_an_attribute)
            if default is None or default is True or default is False:
                pass
            elif isinstance(default, (frozenset, set, tuple, list)):
                # Catch common error of passing ('host') instead of a tuple.
                if isinstance(value, str):
                    raise TypeError(
                        f"Expected a collection, got str: {name}={value!r}")
            else:
                raise TypeError(
                    f"Unknown parameter: {name}={value!r}")
            setattr(self, name, value)

        if self.inline_style is None and 'inline_style' not in kw:
            self.inline_style = self.style

        if kw.get("allow_tags"):
            if kw.get("remove_unknown_tags"):
                raise ValueError("It does not make sense to pass in both "
                                 "allow_tags and remove_unknown_tags")
            self.remove_unknown_tags = False

        self.host_whitelist = frozenset(self.host_whitelist) if self.host_whitelist else ()

    # Used to lookup the primary URL for a given tag that is up for
    # removal:
    _tag_link_attrs = dict(
        script='src',
        link='href',
        # From: http://java.sun.com/j2se/1.4.2/docs/guide/misc/applet.html
        # From what I can tell, both attributes can contain a link:
        applet=['code', 'object'],
        iframe='src',
        embed='src',
        layer='src',
        # FIXME: there doesn't really seem like a general way to figure out what
        # links an <object> tag uses; links often go in <param> tags with values
        # that we don't really know.  You'd have to have knowledge about specific
        # kinds of plugins (probably keyed off classid), and match against those.
        ##object=?,
        # FIXME: not looking at the action currently, because it is more complex
        # than than -- if you keep the form, you should keep the form controls.
        ##form='action',
        a='href',
        )

    def __call__(self, doc):
        """
        Cleans the document.
        """
        try:
            getroot = doc.getroot
        except AttributeError:
            pass  # Element instance
        else:
            doc = getroot()  # ElementTree instance, instead of an element
        # convert XHTML to HTML
        xhtml_to_html(doc)
        # Normalize a case that IE treats <image> like <img>, and that
        # can confuse either this step or later steps.
        for el in doc.iter('image'):
            el.tag = 'img'
        if not self.comments:
            # Of course, if we were going to kill comments anyway, we don't
            # need to worry about this
            self.kill_conditional_comments(doc)

        kill_tags = set(self.kill_tags or ())
        remove_tags = set(self.remove_tags or ())
        allow_tags = set(self.allow_tags or ())

        if self.scripts:
            kill_tags.add('script')
        if self.safe_attrs_only:
            safe_attrs = set(self.safe_attrs)
            for el in doc.iter(etree.Element):
                attrib = el.attrib
                for aname in attrib.keys():
                    if aname not in safe_attrs:
                        del attrib[aname]
        if self.javascript:
            if not (self.safe_attrs_only and
                    self.safe_attrs == defs.safe_attrs):
                # safe_attrs handles events attributes itself
                for el in doc.iter(etree.Element):
                    attrib = el.attrib
                    for aname in attrib.keys():
                        # Compare without case/namespace: an XML-parsed tree
                        # keeps names like ``OnError`` or ``ONCLICK``, which a
                        # browser still runs as event handlers.
                        if _local_name(aname).startswith('on'):
                            del attrib[aname]
            doc.rewrite_links(self._remove_javascript_link,
                              resolve_base_href=False)
            # rewrite_links only visits the lower-case link attributes in
            # defs.link_attrs, so scrub javascript: from link attributes whose
            # name keeps a different case or a namespace prefix as well.
            for el in doc.iter(etree.Element):
                attrib = el.attrib
                for aname in attrib.keys():
                    if _local_name(aname) in _link_attr_local_names:
                        value = attrib[aname]
                        new = self._remove_javascript_link(value)
                        if new != value:
                            attrib[aname] = new
            _remove_attrs_that_bypass_link_cleaning(doc)
            # If we're deleting style then we don't have to remove JS links
            # from styles, otherwise...
            if not self.inline_style:
                for el in _find_styled_elements(doc):
                    old = el.get('style')
                    new = _replace_css_javascript('', old)
                    new = _replace_css_import('', new)
                    if self._has_sneaky_javascript(new):
                        # Something tricky is going on...
                        del el.attrib['style']
                    elif new != old:
                        el.set('style', new)
            if not self.style:
                # Match by local name: libxml2's HTML serializer writes any
                # element whose local name is "style" (any case, any namespace,
                # e.g. an SVG/MathML <style> or an XHTML-parsed <STYLE>) as raw
                # text, so the sanitizer has to see that same set.
                js_styles = []
                for el in _iter_by_local_name(doc, 'style'):
                    if el.get('type', '').lower().strip() == 'text/javascript':
                        # Collect and bulk-remove below (per-element drop_tree()
                        # is quadratic when the elements carry tail text).
                        js_styles.append(el)
                        continue
                    if len(el):
                        # XML-parsed <style> can have child elements; flatten
                        # them to text so nothing in a child's tail (or tag or
                        # attribute) can break out of <style> when serialized.
                        content = _style_text_content(el)
                        for child in list(el):
                            el.remove(child)
                        el.text = content
                    old = el.text or ''
                    new = _replace_css_javascript('', old)
                    # The imported CSS can do anything; we just can't allow:
                    new = _replace_css_import('', new)
                    if self._has_sneaky_javascript(new):
                        # Something tricky is going on...
                        new = '/* deleted */'
                    else:
                        new = self._remove_sneaky_css_comments(new)

                    if new != old:
                        el.text = new
                _bulk_drop(doc, js_styles, _KILL_MARKER,
                           etree.strip_elements, with_tail=False)
        if self.comments:
            kill_tags.add(etree.Comment)
        if self.processing_instructions:
            kill_tags.add(etree.ProcessingInstruction)
        if self.style:
            kill_tags.add('style')
        if self.inline_style:
            etree.strip_attributes(doc, 'style')
        if self.links:
            kill_tags.add('link')
        elif self.style or self.javascript:
            # We must get rid of included stylesheets if Javascript is not
            # allowed, as you can put Javascript in them.  Match by local name
            # so a namespaced or upper-case <link> is handled too.  Bulk-remove
            # (per-element drop_tree() is quadratic with tail text).
            _bulk_drop(
                doc,
                [el for el in _iter_by_local_name(doc, 'link')
                 # Note this kills alternate stylesheets as well
                 if 'stylesheet' in el.get('rel', '').lower()
                 and not self.allow_element(el)],
                _KILL_MARKER, etree.strip_elements, with_tail=False)
        if self.meta:
            kill_tags.add('meta')
        if self.page_structure:
            remove_tags.update(('head', 'html', 'title'))
        if self.embedded:
            # FIXME: is <layer> really embedded?
            # We should get rid of any <param> tags not inside <applet>;
            # These are not really valid anyway.
            stray_params = []
            for el in list(doc.iter('param')):
                parent = el.getparent()
                while parent is not None and parent.tag not in ('applet', 'object'):
                    parent = parent.getparent()
                if parent is None:
                    stray_params.append(el)
            _bulk_drop(doc, stray_params, _KILL_MARKER,
                       etree.strip_elements, with_tail=False)
            kill_tags.update(('applet',))
            # The alternate contents that are in an iframe are a good fallback:
            remove_tags.update(('iframe', 'embed', 'layer', 'object', 'param'))
        if self.frames:
            # FIXME: ideally we should look at the frame links, but
            # generally frames don't mix properly with an HTML
            # fragment anyway.
            kill_tags.update(defs.frame_tags)
        if self.forms:
            remove_tags.add('form')
            kill_tags.update(('button', 'input', 'select', 'textarea'))
        if self.annoying_tags:
            remove_tags.update(('blink', 'marquee'))

        # Remove <base> tags whenever <head> is being removed.
        # According to HTML spec, <base> must be in <head>, but browsers
        # may interpret it even when misplaced, allowing URL hijacking attacks.
        if 'head' in kill_tags or 'head' in remove_tags:
            kill_tags.add('base')

        _remove = deque()
        _kill = deque()
        for el in doc.iter():
            tag = el.tag
            # ``ltag`` matches kill/remove tags without case or namespace, so an
            # XML-parsed tree cannot smuggle <SCRIPT> or an SVG-namespace
            # <script> past tag removal.  ``_local_name`` returns non-string
            # tags (comment/PI nodes) unchanged.
            # ``tag`` is also checked directly to keep the original exact match:
            # that is what matches the comment/PI function tags and any
            # user-supplied kill/remove tag whose spelling we must not normalize
            # away.
            ltag = _local_name(tag)
            if tag in kill_tags or ltag in kill_tags:
                if self.allow_element(el):
                    continue
                _kill.append(el)
            elif tag in remove_tags or ltag in remove_tags:
                if self.allow_element(el):
                    continue
                _remove.append(el)

        if _remove and _remove[0] == doc:
            # We have to drop the parent-most tag, which we can't
            # do.  Instead we'll rewrite it:
            el = _remove.popleft()
            el.tag = 'div'
            el.attrib.clear()
        elif _kill and _kill[0] == doc:
            # We have to drop the parent-most element, which we can't
            # do.  Instead we'll clear it:
            el = _kill.popleft()
            if el.tag != 'html':
                el.tag = 'div'
            el.clear()

        # Drop the collected elements.  Calling drop_tree()/drop_tag() once per
        # element is O(n^2) (each call re-indexes its siblings), so rename the
        # rejected elements to a private marker tag and strip them in one pass.
        # with_tail=False keeps each killed element's tail text, like
        # drop_tree().
        _bulk_drop(doc, _kill, _KILL_MARKER, etree.strip_elements,
                   with_tail=False)
        _bulk_drop(doc, _remove, _UNWRAP_MARKER, etree.strip_tags)

        if self.remove_unknown_tags:
            if allow_tags:
                raise ValueError(
                    "It does not make sense to pass in both allow_tags and remove_unknown_tags")
            allow_tags = set(defs.tags)
        if allow_tags:
            # make sure we do not remove comments/PIs if users want them (which is rare enough)
            if not self.comments:
                allow_tags.add(etree.Comment)
            if not self.processing_instructions:
                allow_tags.add(etree.ProcessingInstruction)

            bad = []
            for el in doc.iter():
                if el.tag not in allow_tags:
                    bad.append(el)
            if bad:
                if bad[0] is doc:
                    el = bad.pop(0)
                    el.tag = 'div'
                    el.attrib.clear()
                # Unwrap all disallowed tags in one linear pass rather than
                # calling drop_tag() per element (which would be O(n^2)).
                _bulk_drop(doc, bad, _UNWRAP_MARKER, etree.strip_tags)
        # Runs regardless of configuration: the break-out markup is created by
        # the browser from attribute text, so the cleaner never sees it as an
        # element and options like javascript=False cannot catch it.
        _remove_attrs_breaking_out_of_raw_text_ancestor(doc)
        if not self.processing_instructions:
            # PIs are kept in this configuration; drop the ones whose data would
            # break out of a bogus comment when serialized as HTML.
            _remove_breakout_processing_instructions(doc)
        if self.add_nofollow:
            for el in _find_external_links(doc):
                if not self.allow_follow(el):
                    rel = el.get('rel')
                    if rel:
                        if ('nofollow' in rel
                                and ' nofollow ' in (' %s ' % rel)):
                            continue
                        rel = '%s nofollow' % rel
                    else:
                        rel = 'nofollow'
                    el.set('rel', rel)

    def allow_follow(self, anchor):
        """
        Override to suppress rel="nofollow" on some anchors.
        """
        return False

    def allow_element(self, el):
        """
        Decide whether an element is configured to be accepted or rejected.

        :param el: an element.
        :return: true to accept the element or false to reject/discard it.
        """
        if el.tag not in self._tag_link_attrs:
            return False
        attr = self._tag_link_attrs[el.tag]
        if isinstance(attr, (list, tuple)):
            for one_attr in attr:
                url = el.get(one_attr)
                if not url:
                    return False
                if not self.allow_embedded_url(el, url):
                    return False
            return True
        else:
            url = el.get(attr)
            if not url:
                return False
            return self.allow_embedded_url(el, url)

    def allow_embedded_url(self, el, url):
        """
        Decide whether a URL that was found in an element's attributes or text
        if configured to be accepted or rejected.

        :param el: an element.
        :param url: a URL found on the element.
        :return: true to accept the URL and false to reject it.
        """
        if self.whitelist_tags is not None and el.tag not in self.whitelist_tags:
            return False
        if not self.host_whitelist:
            return False
        parts = urlsplit(url)
        if parts.scheme not in ('http', 'https'):
            return False

        authority = _get_authority_from_url(url)
        if (parts.netloc or authority) and parts.netloc != authority:
            warnings.warn(f"It's impossible to parse the hostname from URL: '{url}'! "
                          "URL is not allowed because parsers returned ambiguous results.",
                          AmbiguousURLWarning)
            return False

        if parts.hostname in self.host_whitelist:
            return True
        return False

    def kill_conditional_comments(self, doc):
        """
        IE conditional comments basically embed HTML that the parser
        doesn't normally see.  We can't allow anything like that, so
        we'll kill any comments that could be conditional.

        We also kill comments that would "break out" of a raw-text
        ancestor element (e.g. a ``</noscript>`` smuggled inside a comment
        nested in ``<noscript>``) or that contain HTML5 comment-closing
        delimiters (``>`` / ``->`` / ``!>`` / ``-!>`` at the start, or
        ``--!>`` / ``-->`` inside), because browsers reinterpret those as
        live markup even though libxml2 treats them as inert comments.
        """
        self._kill_elements(
            doc,
            lambda el: (_has_conditional_comment(el.text)
                        or _comment_breaks_out_of_raw_text_ancestor(el)
                        or _comment_has_unsafe_delimiter(el.text)),
            etree.Comment)

    def _kill_elements(self, doc, condition, iterate=None):
        bad = []
        for el in doc.iter(iterate):
            if condition(el):
                bad.append(el)
        for el in bad:
            el.drop_tree()

    def _remove_javascript_link(self, link):
        # links like "j a v a s c r i p t:" might be interpreted in IE
        new = _substitute_whitespace('', unquote_plus(link))
        if _has_javascript_scheme(new):
            # FIXME: should this be None to delete?
            return ''
        return link

    _css_unicode_escape_re = re.compile(r'\\([0-9a-fA-F]{1,6})\s?')

    def _decode_css_unicode_escapes(self, style):
        """
        Decode CSS Unicode escape sequences like \\69 or \\000069 to their
        actual character values. This prevents bypassing security checks
        using CSS escape sequences.

        CSS escape syntax: backslash followed by 1-6 hex digits,
        optionally followed by a whitespace character.
        """
        def replace_escape(match):
            hex_value = match.group(1)
            try:
                return chr(int(hex_value, 16))
            except (ValueError, OverflowError):
                # Invalid unicode codepoint, keep original
                return match.group(0)

        return self._css_unicode_escape_re.sub(replace_escape, style)

    def _has_sneaky_javascript(self, style):
        """
        Depending on the browser, stuff like ``e x p r e s s i o n(...)``
        can get interpreted, or ``expre/* stuff */ssion(...)``.  This
        checks for attempt to do stuff like this.

        Typically the response will be to kill the entire style; if you
        have just a bit of Javascript in the style another rule will catch
        that and remove only the Javascript from the style; this catches
        more sneaky attempts.
        """
        # Check the text outside comments only.  Dangerous content that lives
        # *inside* a comment is handled per comment-span by
        # _remove_sneaky_css_comments(), which removes just that span whatever
        # the browser thinks the comment boundary is -- so we do not need to
        # also scan the comment-kept text here (that over-deleted whole benign
        # stylesheets whose comments merely mention a scheme or at-rule).
        style = self._normalize_css_text(_remove_css_comments(style))
        if _has_javascript_scheme(style):
            return True
        if 'expression(' in style:
            return True
        if '@import' in style:
            return True
        if '</noscript' in style:
            # e.g. '<noscript><style><a title="</noscript><img src=x onerror=alert(1)>">'
            return True
        if _looks_like_tag_content(style):
            # e.g. '<math><style><img src=x onerror=alert(1)></style></math>'
            return True
        return False

    def _normalize_css_text(self, text):
        """Decode CSS escapes, drop backslashes and whitespace, lower-case.

        Puts obfuscated CSS into a canonical form for the scheme / expression /
        @import / tag-content checks.
        """
        text = self._decode_css_unicode_escapes(text)
        text = text.replace('\\', '')
        text = _substitute_whitespace('', text)
        return text.lower()

    def _remove_sneaky_css_comments(self, style):
        """
        Look for suspicious code in CSS comment and if found,
        remove the entire comment from the given style.

        Browsers might parse <style> as an ordinary HTML tag
        in some specific context and that might cause code in CSS
        comments to run.
        """
        # Rebuild the string in a single pass.  Replacing each flagged
        # comment with str.replace() rescans and copies the whole stylesheet
        # per comment, which is O(n^2) for many distinct dangerous comments.
        parts = []
        pos = 0  # start of the not-yet-copied run
        for start, end in _iter_css_comment_spans(style):
            comment = style[start:end]
            # Also decode the comment (escapes, whitespace, case) and look for a
            # hidden scheme / expression( / @import.  Removing the whole span
            # neutralizes it whichever way the browser tokenizes the comment, so
            # the enclosing stylesheet does not have to be discarded.
            normalized = self._normalize_css_text(comment)
            if (_has_javascript_scheme(comment) or _looks_like_tag_content(comment)
                    or _has_javascript_scheme(normalized)
                    or 'expression(' in normalized
                    or '@import' in normalized):
                parts.append(style[pos:start])
                parts.append("/* deleted */")
                pos = end
        if not parts:
            return style  # nothing flagged, happy path with no slicing and joining
        parts.append(style[pos:])
        return ''.join(parts)

    def clean_html(self, html):
        result_type = type(html)
        if isinstance(html, (str, bytes)):
            doc = fromstring(html)
        else:
            doc = copy.deepcopy(html)
        self(doc)
        return _transform_result(result_type, doc)

clean = Cleaner()
clean_html = clean.clean_html

############################################################
## Autolinking
############################################################

_link_regexes = [
    re.compile(r'(?P<body>https?://(?P<host>[a-z0-9._-]+)(?:/[/\-_.,a-z0-9%&?;=~]*)?(?:\([/\-_.,a-z0-9%&?;=~]*\))?)', re.I),
    # This is conservative, but autolinking can be a bit conservative:
    re.compile(r'mailto:(?P<body>[a-z0-9._-]+@(?P<host>[a-z0-9_.-]+[a-z]))', re.I),
    ]

_avoid_elements = ['textarea', 'pre', 'code', 'head', 'select', 'a']

_avoid_hosts = [
    re.compile(r'^localhost', re.I),
    re.compile(r'\bexample\.(?:com|org|net)$', re.I),
    re.compile(r'^127\.0\.0\.1$'),
    ]

_avoid_classes = ['nolink']

def autolink(el, link_regexes=_link_regexes,
             avoid_elements=_avoid_elements,
             avoid_hosts=_avoid_hosts,
             avoid_classes=_avoid_classes):
    """
    Turn any URLs into links.

    It will search for links identified by the given regular
    expressions (by default mailto and http(s) links).

    It won't link text in an element in avoid_elements, or an element
    with a class in avoid_classes.  It won't link to anything with a
    host that matches one of the regular expressions in avoid_hosts
    (default localhost and 127.0.0.1).

    If you pass in an element, the element's tail will not be
    substituted, only the contents of the element.
    """
    if el.tag in avoid_elements:
        return
    class_name = el.get('class')
    if class_name:
        class_name = class_name.split()
        for match_class in avoid_classes:
            if match_class in class_name:
                return
    for child in list(el):
        autolink(child, link_regexes=link_regexes,
                 avoid_elements=avoid_elements,
                 avoid_hosts=avoid_hosts,
                 avoid_classes=avoid_classes)
        if child.tail:
            text, tail_children = _link_text(
                child.tail, link_regexes, avoid_hosts, factory=el.makeelement)
            if tail_children:
                child.tail = text
                index = el.index(child)
                el[index+1:index+1] = tail_children
    if el.text:
        text, pre_children = _link_text(
            el.text, link_regexes, avoid_hosts, factory=el.makeelement)
        if pre_children:
            el.text = text
            el[:0] = pre_children

def _link_text(text, link_regexes, avoid_hosts, factory):
    # Work with offsets into the original text, and keep each regex's
    # upcoming candidates (the skipped avoid_hosts matches and the next
    # accepted match) between iterations. Whenever a link is consumed,
    # every cached candidate starts before the new position, so the
    # queue is fully drained and the next call searches fresh text --
    # each part of the text is therefore searched at most once per
    # regex. A position landing inside a cached candidate (a link from
    # another regex consumed its start) invalidates the rest of the
    # queue: the search must restart from the position because a match
    # starting there may differ from any earlier one.
    leading_text = None
    links = []
    pos = 0
    pending = defaultdict(deque)

    def is_avoided(match):
        host = match.group('host')
        for host_regex in avoid_hosts:
            if host_regex.search(host):
                return True
        return False

    def next_match(regex):
        # Returns the first match at or after pos whose host is not avoided.
        queue = pending[regex]
        while queue and queue[0] is not None and queue[0].start() < pos:
            if queue.popleft().end() > pos:
                # pos is inside a cached candidate: search again from pos.
                queue.clear()
        if not queue:
            search_pos = pos
            while 1:
                match = regex.search(text, search_pos)
                queue.append(match)
                if match is None or not is_avoided(match):
                    break
                search_pos = match.end()

        # Search invariant: the queue always ends with the first
        # non-avoided match found (queue[-1]) or with None once the
        # regex is exhausted, so queue[-1] is this regex's next
        # candidate regardless of how many entries were popped.
        return queue[-1]

    while 1:
        best_match = None
        for regex in link_regexes:
            match = next_match(regex)
            if match is None:
                continue
            if best_match is None or match.start() < best_match.start():
                best_match = match
        if best_match is None:
            if links:
                links[-1].tail = text[pos:]
            else:
                leading_text = text[pos:]
            break
        link = best_match.group(0)
        end = best_match.end()
        if link.endswith('.') or link.endswith(','):
            # These punctuation marks shouldn't end a link
            end -= 1
            link = link[:-1]
        prev_text = text[pos:best_match.start()]
        if links:
            links[-1].tail = prev_text
        else:
            leading_text = prev_text
        anchor = factory('a')
        anchor.set('href', link)
        body = best_match.group('body')
        if not body:
            body = link
        if body.endswith('.') or body.endswith(','):
            body = body[:-1]
        anchor.text = body
        links.append(anchor)
        pos = end
    return leading_text, links

def autolink_html(html, *args, **kw):
    result_type = type(html)
    if isinstance(html, (str, bytes)):
        doc = fromstring(html)
    else:
        doc = copy.deepcopy(html)
    autolink(doc, *args, **kw)
    return _transform_result(result_type, doc)

autolink_html.__doc__ = autolink.__doc__

############################################################
## Word wrapping
############################################################

_avoid_word_break_elements = ['pre', 'textarea', 'code']
_avoid_word_break_classes = ['nobreak']

def word_break(el, max_width=40,
               avoid_elements=_avoid_word_break_elements,
               avoid_classes=_avoid_word_break_classes,
               break_character=chr(0x200b)):
    """
    Breaks any long words found in the body of the text (not attributes).

    Doesn't effect any of the tags in avoid_elements, by default
    ``<textarea>`` and ``<pre>``

    Breaks words by inserting &#8203;, which is a unicode character
    for Zero Width Space character.  This generally takes up no space
    in rendering, but does copy as a space, and in monospace contexts
    usually takes up space.

    See http://www.cs.tut.fi/~jkorpela/html/nobr.html for a discussion
    """
    # Character suggestion of &#8203 comes from:
    #   http://www.cs.tut.fi/~jkorpela/html/nobr.html
    if el.tag in _avoid_word_break_elements:
        return
    class_name = el.get('class')
    if class_name:
        dont_break = False
        class_name = class_name.split()
        for avoid in avoid_classes:
            if avoid in class_name:
                dont_break = True
                break
        if dont_break:
            return
    if el.text:
        el.text = _break_text(el.text, max_width, break_character)
    for child in el:
        word_break(child, max_width=max_width,
                   avoid_elements=avoid_elements,
                   avoid_classes=avoid_classes,
                   break_character=break_character)
        if child.tail:
            child.tail = _break_text(child.tail, max_width, break_character)

def word_break_html(html, *args, **kw):
    result_type = type(html)
    doc = fromstring(html)
    word_break(doc, *args, **kw)
    return _transform_result(result_type, doc)

_word_re = re.compile(r'\S+')

def _break_text(text, max_width, break_character):
    # Break each over-long word in one pass.
    def _break_word(match):
        word = match.group(0)
        if len(word) > max_width:
            return _insert_break(word, max_width, break_character)
        return word
    return _word_re.sub(_break_word, text)

_break_prefer_re = re.compile(r'[^a-z]', re.I)

def _insert_break(word, width, break_character):
    # Walk the word by offset to avoid re-slicing it for every chunk.
    parts = []
    pos = 0
    while len(word) - pos > width:
        end = width
        last_break = None
        for last_break in _break_prefer_re.finditer(word, pos, pos + width):
            pass
        if last_break is not None:
            # Only walk back up to 10 characters to find a nice break:
            if last_break.end() - pos > width-10:
                # FIXME: should the break character be at the end of the
                # chunk, or the beginning of the next chunk?
                end = last_break.end() - pos
        parts.append(word[pos:pos + end])
        parts.append(break_character)
        pos += end
    parts.append(word[pos:])
    return ''.join(parts)
    
