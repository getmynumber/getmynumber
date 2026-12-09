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
                            edit.get_by_role("link", name="Edit", exact=True).click()
                            expect(page.get_by_role("textbox", name="Campaign-specific terms")).to_be_visible()
                            expect(page.get_by_role("button", name="Save Changes")).to_be_visible()
                        prefix = "/admin/charity/" if role == "admin" else "/partner/"
                        page.goto(origin + prefix + "browser-ops/entries")
                        row = page.get_by_role("row").filter(has_text="Test Entry")
                        row.get_by_role("button", name="Mark paid").click()
                        expect(row.get_by_role("cell", name="Yes", exact=False)).to_be_visible()
                        row.get_by_role("checkbox").check()
                        page.get_by_role("button", name="Unmark", exact=True).first.click()
                        expect(row.get_by_role("button", name="Mark paid")).to_be_visible()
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
                            page.goto(origin + "/browser-ops")
                            page.locator(".nav-menu summary").click()
                            expect(page.get_by_role("link", name="Contact Us", exact=True)).to_be_visible()
                            self.assertTrue(page.get_by_role("link", name="Contact Us", exact=True).evaluate(
                                """link => { const box = link.getBoundingClientRect();
                                    const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
                                    return link.contains(hit); }"""
                            ))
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
