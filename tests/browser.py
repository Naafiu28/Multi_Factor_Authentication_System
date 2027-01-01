"""Uses the pages like a person, in a real browser, with a virtual passkey device.

    python tests/browser.py http://localhost:8000          the folder "web", served as files: the demo
    python tests/browser.py http://localhost:8001 python   the real server, started with a fresh data folder
"""
import base64
import os
import re
import sys
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mfa import totp  # noqa: E402

BASE = sys.argv[1].rstrip("/") + "/"
PYTHON = "python" in sys.argv
CHROME = os.environ.get("CHROME")
PASSWORD = "correct horse battery"
NAME = f"nafi{int(time.time()) % 100000}"
problems = []


def watch(page):
    page.on("pageerror", lambda error: problems.append(f"{page.url}: {error}"))
    page.on("console", lambda m: m.type in ("error", "warning") and "status of 4" not in m.text and problems.append(f"{page.url}: {m.text}"))
    page.set_default_timeout(15_000)
    return page


def go(page, where=""):
    page.goto(f"{BASE}#/{where}")
    page.reload()
    page.wait_for_selector("main h1")


def code_from(secret, shift=0):
    raw = base64.b32decode(secret + "=" * (-len(secret) % 8))
    return totp.code_at(raw, int(time.time() // 30) + shift)


def passkey_device(page):
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True}})


def sign_in(page, password=PASSWORD):
    go(page, "sign-in")
    page.get_by_label("User name").fill(NAME)
    page.get_by_label("Password").fill(password)


def the_digits_are_right(page):
    """The page shows what an authenticator app would show after scanning its QR code."""
    go(page)
    shown = "".join(page.locator(".drain").first.locator(".digits b").all_inner_texts())
    saved = page.evaluate("JSON.parse(localStorage.getItem('second-key/page/phone'))")
    secret = base64.b32encode(base64.urlsafe_b64decode(saved + "=" * (-len(saved) % 4))).decode().rstrip("=")
    assert shown in {code_from(secret), code_from(secret, -1)}, shown
    try:
        import cv2
        import numpy
        picture = cv2.imdecode(numpy.frombuffer(page.locator(".phone .qr").screenshot(), numpy.uint8), cv2.IMREAD_COLOR)
        scanned = cv2.QRCodeDetector().detectAndDecode(picture)[0]
        assert not scanned or scanned == f"otpauth://totp/Second%20Key:your%20phone?secret={secret}&issuer=Second%20Key", scanned
        print("    QR code", "read" if scanned else "not found by this decoder")
    except ImportError:
        pass
    page.get_by_label("The six digits on your phone").fill(shown)
    page.get_by_role("button", name="Check").click()
    expect(page.locator(".phone .said")).to_contain_text("That’s it")
    page.get_by_role("button", name="Check").click()
    expect(page.locator(".phone .said")).to_contain_text("used already")
    page.get_by_label("Device").select_option("unknown")
    expect(page.locator(".answer")).to_have_text("It asks for the second key.")
    page.get_by_label("Place").select_option("cafe")
    expect(page.locator(".reasons")).to_contain_text("That makes 60.")


def a_whole_life(page):
    passkey_device(page)
    go(page, "join")
    page.get_by_label("User name").fill(NAME)
    page.get_by_label("Password").fill("password1")
    page.get_by_role("button", name="Next: your phone").click()
    expect(page.get_by_role("alert")).to_contain_text("first that attackers try")
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Next: your phone").click()
    page.get_by_text("Can't scan it?").click()
    secret = page.locator(".scan code").inner_text().replace(" ", "")
    page.get_by_label("The six digits").fill("12345")
    page.get_by_role("button", name="Finish").click()
    expect(page.get_by_role("alert")).to_contain_text("That isn't the code we expected")
    page.get_by_label("The six digits").fill(code_from(secret, -1))
    page.get_by_role("button", name="Finish").click()
    page.wait_for_selector(".codes")
    codes = page.locator(".codes li").all_inner_texts()
    assert len(codes) == 10
    assert all(re.fullmatch(r"[2-9A-Z]{5}-[2-9A-Z]{5}", code) for code in codes)
    page.get_by_text("I wrote them down").click()
    expect(page.get_by_role("heading", level=1)).to_have_text(f"You're in, {NAME}")

    # The same browser, so the password is enough
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Sign in")
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("heading", level=1)).to_have_text(f"You're in, {NAME}")

    page.get_by_label("Name for a new passkey").fill("Test <i>key</i>")
    page.get_by_role("button", name="Add a passkey").click()
    expect(page.get_by_role("row", name="Passkey: Test <i>key</i>")).to_be_visible()
    page.get_by_role("button", name="Make new ones").click()
    page.wait_for_selector(".codes")
    fresh = page.locator(".codes li").all_inner_texts()
    assert not set(fresh) & set(codes)
    page.get_by_text("I wrote them down").click()

    def forget_this_browser():
        """What a new computer looks like to the site."""
        page.get_by_role("button", name="Sign out").click()
        page.wait_for_selector("text=New here?")
        if PYTHON:
            page.context.clear_cookies()
        else:
            page.get_by_label("Device").select_option("unknown")

    def second_key():
        page.get_by_label("Password").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_role("heading", level=1)).to_have_text("Second key, please")

    forget_this_browser()
    second_key()
    page.get_by_role("button", name="Use your passkey").click()
    expect(page.get_by_role("heading", level=1)).to_have_text(f"You're in, {NAME}")
    expect(page.locator(".log tr").first).to_contain_text("passkey")

    forget_this_browser()
    second_key()
    field = page.get_by_label("Six digits from your app, or a backup code")
    field.fill(codes[0])
    page.get_by_role("button", name="Open").click()
    expect(page.get_by_role("alert")).to_have_text("That backup code is wrong or was used already")
    field.fill(fresh[0].lower())
    page.get_by_role("button", name="Open").click()
    expect(page.get_by_role("row", name="Backup codes").first).to_contain_text("9 of 10 left")

    forget_this_browser()
    second_key()
    field.fill(code_from(secret))
    page.get_by_role("button", name="Open").click()
    expect(page.get_by_role("heading", level=1)).to_have_text(f"You're in, {NAME}")
    before = page.get_by_role("button", name=re.compile("^Forget")).count()
    page.get_by_role("button", name=re.compile("^Forget")).first.click()
    expect(page.get_by_role("button", name=re.compile("^Forget"))).to_have_count(before - 1)
    page.get_by_role("button", name="Remove the passkey").click()
    expect(page.get_by_role("row", name="Passkey:")).to_have_count(0)


def every_attack(page):
    go(page, "break-in")
    for i in range(10):
        page.locator(".list button").nth(i).click()
        end = page.locator(".end-of-it strong")
        expect(end).to_have_text("You're in." if i == 9 else "You’re out.")


def fits_a_phone(page):
    for where in ["", "sign-in", "join", "break-in"]:
        go(page, where)
        page.wait_for_timeout(200)
        too_wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
        assert too_wide <= 0, f"#/{where} is {too_wide}px too wide"
        nameless = page.evaluate("""[...document.querySelectorAll('input, select, button, a')]
            .filter(e => !(e.labels?.length || e.textContent.trim() || e.getAttribute('aria-label'))).map(e => e.outerHTML)""")
        assert nameless == [], nameless


with sync_playwright() as p:
    def run(name, journey, **options):
        start = time.time()
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        journey(watch(browser.new_context(**options).new_page()))
        browser.close()
        assert not problems, "\n".join(problems)
        print(f"ok  {name} ({time.time() - start:.1f}s)", flush=True)

    desktop = {"viewport": {"width": 1280, "height": 800}}
    run("the six digits are real", the_digits_are_right, **desktop)
    run("an account from start to end", a_whole_life, **desktop)
    run("ten attacks", every_attack, **desktop, reduced_motion="reduce")
    run("every page fits a phone", fits_a_phone, viewport={"width": 360, "height": 740}, is_mobile=True, has_touch=True)
print("All journeys passed.")
