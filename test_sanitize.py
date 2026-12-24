"""Offline tests. Run python -B test_sanitize.py [--dom] from this directory.
For an integrated copy set MAIL_TEST_APP and MAIL_TEST_UI to the local source files.
No application startup, sockets, accounts, or saved browser profile are needed.
"""
import base64
import html
import os
from pathlib import Path
import re
import sys
import unittest
import urllib.parse
from html.parser import HTMLParser

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "app.py"
UI = HERE / "webmail.html"
DOM = "--dom" in sys.argv
if DOM:
    sys.argv.remove("--dom")


def segment(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


def cleaner(app_path, patch=False):
    app = Path(app_path).read_text(encoding="utf-8")
    class_start = "class Sanitizer(HTMLParser):"
    code = segment(app, "DROP_TAGS =", class_start)
    code += ((HERE / "sanitizer.inc").read_text(encoding="utf-8") if patch else
             segment(app, class_start, "def is_mostly_chinese("))
    scope = dict(html=html, HTMLParser=HTMLParser, re=re, urllib=urllib)
    exec(compile(code, str(app_path), "exec"), scope)
    return scope["sanitize_html"]


FOLDER = "项目/2026+A & B"
GIF = "R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="
HEADER = ('<!doctype html><html><head><meta charset="utf-8">'
          '<base href="https://tracking.invalid/">'
          '<link rel="stylesheet" href="https://tracking.invalid/style">'
          '<title>hidden title</title><style>body{color:transparent}</style>'
          '<noscript><meta name="ignored"></noscript></head><body>')
MAIL = (HEADER + '<p>项目进度 &amp; 交付</p>'
        '<table><caption>统计</caption><tr><th>内容</th><th>份数</th></tr>'
        '<tr><td>附件</td><td>2</td></tr></table>'
        '<img alt="外部图" src="https://tracking.invalid/pixel" srcset="https://tracking.invalid/set">'
        '<a href="https://links.invalid/"><span><img src="CID:logo%40example.invalid" alt="标志"></span></a>'
        '<img src="cid:retry" alt="数据图">'
        '<script type="application/json">{"hidden":"yes"}</script></body></html>')

clean = cleaner(os.getenv("MAIL_TEST_APP", SOURCE), patch=False)


def sanitize(source):
    return clean(source, FOLDER, 7)


class FilterTests(unittest.TestCase):
    def test_header_metadata(self):
        result = sanitize(MAIL)
        self.assertIn("<p>项目进度 &amp; 交付</p>", result)
        self.assertIn("<td>附件</td><td>2</td>", result)
        for word in ("hidden", "tracking.invalid", "<style", "<base", "<title", "<script", "<head"):
            self.assertNotIn(word, result)

    def test_void_or_unclosed_head(self):
        for prefix in ("<meta>", "<LINK>", "<base>", "<embed>", "<meta/>", "<head><meta>",
                       "<head><title>private</head><body>", "<head><noscript><link><body>",
                       "<head><meta><link><base></head>", "<head><meta><title>private</title>"):
            with self.subTest(prefix=prefix):
                self.assertEqual(sanitize(prefix + "<p>正文</p>"), "<p>正文</p>")

    def test_mixed_omitted_subtrees(self):
        for content in ("<object>HIDE<embed><iframe>HIDE</object>",
                        "<form>HIDE</svg></link>HIDE</form>",
                        "<svg><svg></svg>HIDE</svg>",
                        "<template>HIDE<meta></template>",
                        "<noscript><img><link>HIDE</noscript>",
                        "<iframe>HIDE</head><body>HIDE</iframe>",
                        "<style>.hidden{display:none}</style><script>HIDE</script>"):
            with self.subTest(content=content):
                self.assertEqual(sanitize("A" + content + "B"), "AB")

    def test_malformed_final_markup_and_preserved_spaces(self):
        self.assertEqual(sanitize("A<form>secret</object>secret"), "A")
        self.assertEqual(sanitize("<pre>  A\n  B  </pre>"), "<pre>  A\n  B  </pre>")
        self.assertEqual(sanitize("Fish & Chips &unfinished"), "Fish &amp; Chips &amp;unfinished")
        self.assertEqual(sanitize(" \n<head><title>title</title><meta></head>  "), "")

    def test_safe_formatting(self):
        original = '<table role="presentation"><tr><td colspan="2" dir="rtl">字</td></tr></table>'
        self.assertEqual(sanitize(original), original)
        self.assertEqual(sanitize('<p class="ignored" style="display:none" id="app" onclick="ignore()">A</p>'),
                         "<p>A</p>")

    def test_cid_parameters_stay_data(self):
        result = sanitize('<img src="CID:a%2Bb%40example%26member%3Dother">')
        url = urllib.parse.urlsplit(html.unescape(result.split('"')[1]))
        self.assertEqual(url.path, "/api/cid")
        self.assertEqual(urllib.parse.parse_qs(url.query), {
            "folder": [FOLDER], "uid": ["7"], "cid": ["a+b@example&member=other"]})
        for bad in ("cid:", "cid:a%00b", "cid:%FF", "https://tracking.invalid/x",
                    "/api/cid?member=other", "//tracking.invalid", "data:image/svg+xml;base64,AAAA"):
            with self.subTest(bad=bad):
                self.assertEqual(sanitize(f'<img src="{bad}" alt="图"><p>正文</p>'), '<img alt="图"><p>正文</p>')

    def test_images(self):
        self.assertEqual(sanitize('<img src="data:image/gif;base64,AA\r\nAA">'),
                         '<img src="data:image/gif;base64,AAAA">')
        self.assertEqual(sanitize('<img src="data:image/png;base64,AAA">'), "<img>")
        self.assertEqual(sanitize('<img src="data:image/png;base64,' + "A"*2097152 + '">'), "<img>")

    def test_safe_links(self):
        for target in ("https://links.invalid/path", "http://links.invalid", "mailto:test@example.invalid"):
            with self.subTest(target=target):
                self.assertEqual(sanitize(f'<a href="{target}">打开</a>'),
                                 f'<a href="{target}" target="_blank" rel="noopener noreferrer">打开</a>')
        for target in ("javascript:void(0)", "https://u@links.invalid", "data:text/plain,hello",
                       "/api/send", "//links.invalid", "https://[x", "https://a\nb.com"):
            with self.subTest(target=target):
                self.assertEqual(sanitize(f'<a href="{target}">打开</a>'), "<a>打开</a>")

    def test_escaped_sender_markup(self):
        self.assertEqual(sanitize('<p>&lt;img src=x&gt;</p>'), "<p>&lt;img src=x&gt;</p>")
        self.assertEqual(sanitize('<img alt="A &quot; B &amp; C" onerror="ignore()">'),
                         '<img alt="A &quot; B &amp; C">')


def renderer():
    source = Path(os.getenv("MAIL_TEST_UI", UI)).read_text(encoding="utf-8")
    css = segment(source, "<style>", "</style>") + "</style>"
    js = segment(source, "const MAIL_BODY_ELEMENTS=", "function renderDetail(")
    return css, """(()=>{
      let cur=null,curRef=null,detailEpoch=0,mailWorkspace=null,me="legacy@example.invalid";
      const $=s=>document.querySelector(s),scopeKey=()=>curRef?.member||"legacy";
      const cleanUid=n=>Number.isSafeInteger(Number(n))&&Number(n)>0?Number(n):0;
      const memberAccount=id=>mailWorkspace&&id==="member-a"?{id}:null;
      """ + js + """
      window.readFixture=({html,folder,legacy})=>{
       cancelMailCidReader();detailEpoch++;
        cur={uid:7,html,text:"plain fallback"};
       curRef={folder,uid:7,member:legacy?"":"member-a",validity:35};
        mailWorkspace=legacy?null:{csrf:"fixture"};
       renderMailBody(cur,curRef)
      };
      window.leaveFixture=()=>{cancelMailCidReader();detailEpoch++;cur=null};
    })()"""


@unittest.skipUnless(DOM, "pass --dom for offline Playwright checks")
class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        os.environ["TMP"] = os.environ["TEMP"] = os.environ["TMPDIR"] = str(HERE)
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        chromium = cls.playwright.chromium
        cls.browser = chromium.launch(executable_path=os.getenv("MAIL_TEST_BROWSER", chromium.executable_path),
                                      args=["--disable-background-networking", "--no-first-run"])
        cls.addClassCleanup(cls.browser.close)
        cls.css, cls.js = renderer()

    def run_dom(self, width, legacy):
        ctx = self.browser.new_context(offline=True, viewport={"width": width, "height": 780},
                                       is_mobile=width < 600, has_touch=width < 600, service_workers="block")
        self.addCleanup(ctx.close)
        index = "https://fixture.invalid/"
        seen, denied, errors, late = [], [], [], []

        def exchange(route):
            url = route.request.url
            if url == index:
                return route.fulfill(content_type="text/html; charset=utf-8",
                                     body='<!doctype html><meta name="viewport" content="width=device-width">'
                                          + self.css + '<div id="workspace" class="reading"><div id="mbody"></div></div>')
            if url.startswith(index + "api/cid?"):
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
                seen.append(q)
                if q["cid"] == ["retry"] and sum(x["cid"]==["retry"] for x in seen)==1:
                    return route.fulfill(status=404, content_type="text/plain", body="missing")
                if q["cid"] == ["later"]:
                    late.append(route)
                    return
                return route.fulfill(content_type="image/gif", body=base64.b64decode(GIF))
            denied.append(url)
            return route.abort()

        ctx.route("**/*", exchange)
        page = ctx.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.set_default_timeout(4000)
        page.goto(index)
        page.add_script_tag(content=self.js)
        click = (lambda el: el.tap()) if width < 600 else (lambda el: el.click())

        def display(markup):
            page.evaluate("data => readFixture(data)", dict(html=markup, folder=FOLDER, legacy=legacy))

        display(sanitize(MAIL))
        page.wait_for_timeout(70)
        self.assertIn("项目进度 & 交付", page.locator(".mbody").inner_text())
        self.assertTrue(page.locator("table.mail-data-table").is_visible())
        self.assertEqual(page.locator(".mail-table-scroll").get_attribute("aria-label"), "邮件表格")
        self.assertEqual(page.locator(".mail-image-alt").inner_text(), "外部图")
        buttons = page.locator("button.mail-inline-image")
        self.assertEqual(page.locator("a button,.mbody script").count(), 0)
        expected = {"uid": ["7"], "folder": [FOLDER], "cid": ["logo@example.invalid"]}
        if not legacy:
            expected.update(member=["member-a"], uid_validity=["35"])
        if legacy:
            # The old unscoped session has no stable UIDVALIDITY authorization; leave manual loading.
            self.assertEqual(buttons.count(), 2)
            self.assertEqual(seen, [])
            click(buttons.first)
            page.locator('img[alt="标志"]').wait_for()
            click(buttons.first)
        else:
            # Opening a scoped mail loads its two CID images without a click.
            page.locator('img[alt="标志"]').wait_for()
        page.locator("button:has-text('重试')").wait_for()
        self.assertCountEqual(seen, [expected, dict(expected, cid=["retry"])])
        click(page.locator("button:has-text('重试')"))
        page.locator('img[alt="数据图"]').wait_for()
        self.assertEqual(seen[-1], dict(expected, cid=["retry"]))
        self.assertEqual(page.url, index)
        self.assertEqual(page.locator(".mail-inline-image").count(), 0)
        self.assertEqual(len(seen), 3)
        display(sanitize('<img src="cid:later">'))
        if not legacy:
            page.wait_for_timeout(100)
            self.assertEqual(len(late),1)
            self.assertEqual(seen[-1],dict(expected,cid=["later"]))
        page.evaluate("leaveFixture()")
        if legacy:
            click(buttons.first)
        else:
            try:
                late[0].fulfill(content_type="image/gif",body=base64.b64decode(GIF))
            except Exception:
                # Fetch may already have been cancelled by the browser.
                pass
        page.wait_for_timeout(60)
        self.assertEqual(page.locator("#mbody img").count(),0)
        before_bad=len(seen)
        cid = "/api/cid?" + urllib.parse.urlencode({"folder": FOLDER, "uid": 7, "cid": "bad"})
        display("".join(f'<img src="{html.escape(cid + extra)}" alt="denied">' for extra in
                        ("&member=other", "&uid_validity=99", "&uid=8", "&folder=x", "&extra=1")))
        self.assertEqual(buttons.count(), 0)
        self.assertEqual(page.locator(".mail-image-alt").count(), 5)
        display(sanitize(f'<img src="data:image/gif;base64,{GIF}">'))
        page.locator(".mbody img").wait_for()
        self.assertEqual(len(seen), before_bad)
        self.assertEqual(denied, [])
        self.assertEqual(errors, [])

    def test_desktop(self):
        self.run_dom(1320, False)

    def test_mobile(self):
        self.run_dom(390, False)

    def test_single_account(self):
        self.run_dom(1024, True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
