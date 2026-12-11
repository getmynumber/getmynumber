import os
import threading
import unittest
from unittest.mock import patch

from werkzeug.serving import make_server
from werkzeug.security import generate_password_hash

from test_checkout import Charity, Entry, app, db
from raffle_multi import CharityUser

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipIf(sync_playwright is None, "Playwright is unavailable")
class CampaignBrowserTest(unittest.TestCase):
    def test_entry_buttons_in_browser_for_both_roles(self):
        with app.app_context():
            campaign = Charity(slug="browser-ops", name="Browser Campaign", max_number=250,
                               partner_dashboard_enabled=True)
            db.session.add(campaign)
            db.session.flush()
            db.session.add(CharityUser(charity_id=campaign.id, username="partner",
                                       password_hash=generate_password_hash("test-password")))
            db.session.add(Entry(charity_id=campaign.id, name="Test Entry", email="test@example.com",
                                 number=4, payment_ref=1))
            db.session.commit()
            campaign_id = campaign.id

        server = make_server("127.0.0.1", 0, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        try:
            with patch.dict(os.environ, ADMIN_USERNAME="admin", ADMIN_PASSWORD="test-password"):
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch()
                    for role in ("admin", "partner"):
                        page = browser.new_page(viewport={"width": 1280, "height": 720})
                        page.route("**/*", lambda route: route.continue_() if
                                   route.request.url.startswith(origin + "/") else route.abort())
                        login_path = "/admin/charities" if role == "admin" else "/partner/login"
                        page.goto(origin + login_path)
                        if role == "partner":
                            page.locator('input[name="slug"]').fill("browser-ops")
                        page.locator('input[name="username"]').fill(role)
                        page.locator('input[name="password"]').fill("test-password")
                        page.get_by_role("button", name="Log in").click()
                        if role == "admin":
                            expect(page.get_by_role("button", name="Add / Save")).to_be_visible()
                            expect(page.locator("#campaign_terms_editor")).to_have_count(0)
                            edit = page.get_by_role("row").filter(has_text="Browser Campaign")
                            page.set_viewport_size({"width": 320, "height": 844})
                            self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
                            edit.get_by_role("link", name="Edit", exact=True).click()
                            page.set_viewport_size({"width": 1280, "height": 720})
                            expect(page.get_by_role("textbox", name="Campaign-specific terms")).to_be_visible()
                            expect(page.get_by_role("button", name="Save Changes")).to_be_visible()
                        prefix = "/admin/charity/" if role == "admin" else "/partner/"
                        page.goto(origin + prefix + "browser-ops/entries")
                        summary = page.locator(".entry-summary")
                        expect(summary.locator(":scope > div")).to_have_count(2)
                        box = summary.bounding_box()
                        self.assertAlmostEqual(box["x"] + box["width"] / 2, 640, delta=2)
                        page.set_viewport_size({"width": 320, "height": 844})
                        self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320,
                                         page.evaluate("""Array.from(document.querySelectorAll('body *'))
                                             .filter(el => el.getBoundingClientRect().right > innerWidth + 1)
                                             .slice(0, 10).map(el => [el.tagName, el.className, el.id])"""))
                        row = page.get_by_role("row").filter(has_text="Test Entry")
                        expect(row).to_have_css("display", "table-row")
                        self.assertLessEqual(row.bounding_box()["height"], 44)
                        table_scroll = page.get_by_role("region", name="Campaign entries")
                        self.assertTrue(table_scroll.evaluate("el => el.scrollWidth > el.clientWidth"))
                        expect(page.get_by_role("columnheader", name="Earmark")).to_have_count(0)
                        expect(row.get_by_role("link", name="Edit", exact=True)).to_be_visible()
                        select_all = page.get_by_role("checkbox", name="Select all entries")
                        select_all.check()
                        expect(row.get_by_role("checkbox")).to_be_checked()
                        select_all.uncheck()
                        expect(row.get_by_role("checkbox")).not_to_be_checked()
                        row.get_by_role("button", name="Mark paid").click()
                        expect(row.get_by_role("cell", name="Yes", exact=False)).to_be_visible()
                        row.get_by_role("checkbox").check()
                        page.get_by_role("button", name="Unmark", exact=True).first.click()
                        expect(row.get_by_role("button", name="Mark paid")).to_be_visible()
                        page.set_viewport_size({"width": 1280, "height": 720})
                        page.goto(origin + f"/{role}/campaign/browser-ops/live")
                        expect(page.locator(".ticket-chip")).to_have_count(250)
                        expect(page.locator("#live-sold")).to_have_text("Tickets sold: 0 / 250 (0%)")
                        for width, height in ((1280, 720), (390, 844)):
                            page.set_viewport_size({"width": width, "height": height})
                            board = page.locator("#live-board").bounding_box()
                            self.assertLessEqual(board["y"] + board["height"], height + 1)
                            self.assertLessEqual(page.locator("#live-sold").bounding_box()["y"], height - 10)
                            self.assertLessEqual(page.evaluate("document.documentElement.scrollHeight"), height)
                            self.assertLess(page.locator(".live-list.taken").bounding_box()["height"],
                                            page.locator(".live-list.available").bounding_box()["height"])
                        if role == "admin":
                            page.evaluate("""Object.defineProperty(document, 'fullscreenEnabled', {value: false})""")
                            with page.expect_response(lambda response: response.url.endswith("/live/status"),
                                                      timeout=8000):
                                page.get_by_role("button", name="Full screen", exact=True).click()
                                expect(page.locator("#fullscreen-status")).to_contain_text("Full screen is unavailable")
                            expect(page.locator("#fullscreen-status")).to_contain_text("Full screen is unavailable")
                            for path, title in (("/terms", "Get My Number Website Terms and Conditions"),
                                                ("/privacy", "Privacy Policy")):
                                page.goto(origin + path)
                                expect(page.get_by_role("heading", level=1)).to_have_text(title)
                                expect(page.locator(".page-legal .legal-content").first).to_be_visible()
                                expect(page.get_by_role("heading", name="Contact details")).to_be_visible()
                                for width in (390, 1280):
                                    page.set_viewport_size({"width": width, "height": 844})
                                    card = page.locator(".page-legal").bounding_box()
                                    self.assertLessEqual(card["x"] + card["width"], width)
                                    self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), width)
                            for path in ("/contact", "/terms", "/privacy"):
                                page.set_viewport_size({"width": 320, "height": 844})
                                page.goto(origin + path)
                                emails = page.locator("section.card p a[href^='mailto:']")
                                self.assertGreater(emails.count(), 0)
                                for email in emails.all():
                                    self.assertTrue(email.evaluate("""link => {
                                        const box = link.closest('section.card').getBoundingClientRect();
                                        return link.parentElement.innerText.trim().endsWith(link.textContent.trim())
                                            && Array.from(link.getClientRects()).every(rect =>
                                                rect.left >= box.left && rect.right <= box.right);
                                    }"""))
                                self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
                            page.set_viewport_size({"width": 1280, "height": 720})
                            page.goto(origin + "/")
                            expect(page.locator(".nav-links > a")).to_have_text(
                                ["Contact Us", "How It Works", "Admin", "Partner"]
                            )
                            menu = page.locator(".nav-links .nav-menu")
                            expect(menu.locator("summary")).to_have_text("☰")
                            menu.locator("summary").click()
                            expect(menu.get_by_role("link", name="Past Campaigns")).to_have_attribute("href", "/past-campaigns")
                            expect(menu.get_by_role("link", name="Contact Us")).to_be_visible()
                            expect(menu.get_by_role("link", name="Admin Log In")).to_have_attribute("href", "/admin/charities")
                            expect(menu.get_by_role("link", name="Partner Log In")).to_have_attribute("href", "/partner/login")
                            menu.locator("div").click(position={"x": 3, "y": 3})
                            expect(menu).to_have_attribute("open", "")
                            page.locator(".nav").click(position={"x": 200, "y": 4})
                            expect(menu).to_have_attribute("open", "")
                            page.get_by_role("heading", level=1).click()
                            expect(menu.get_by_role("link", name="Contact Us")).to_be_hidden()
                            with app.app_context():
                                db.session.get(Charity, campaign_id).show_in_past = True
                                db.session.commit()
                            page.reload()
                            for width in (390, 1280):
                                page.set_viewport_size({"width": width, "height": 844})
                                card = page.locator("#past-tiles .cause-tile")
                                expect(card).to_have_count(1)
                                box = card.bounding_box()
                                self.assertAlmostEqual(box["x"] + box["width"] / 2, width / 2, delta=2)
                            with app.app_context():
                                db.session.get(Charity, campaign_id).show_in_past = False
                                db.session.commit()

                            page.set_viewport_size({"width": 390, "height": 844})
                            page.goto(origin + "/browser-ops")
                            expect(page.locator(".nav-links")).to_be_hidden()
                            page.locator(".nav-menu-mobile summary").click()
                            expect(page.get_by_role("link", name="Contact Us", exact=True)).to_be_visible()
                            self.assertTrue(page.get_by_role("link", name="Contact Us", exact=True).evaluate(
                                """link => { const box = link.getBoundingClientRect();
                                    const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
                                    return link.contains(hit); }"""
                            ))
                            page.locator(".campaign-name").click()
                            expect(page.get_by_role("link", name="Contact Us", exact=True)).to_be_hidden()
                        page.close()
                    browser.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
            with app.app_context():
                Entry.query.filter_by(charity_id=campaign_id).delete()
                CharityUser.query.filter_by(charity_id=campaign_id).delete()
                db.session.delete(db.session.get(Charity, campaign_id))
                db.session.commit()
