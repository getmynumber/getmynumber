import re
import unittest
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from datetime import datetime
from html.parser import HTMLParser
from unittest.mock import patch

from test_checkout import Charity, Entry, app, db
from raffle_multi import migrate_campaign_features


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.invalid = False

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            self.depth += 1
            self.invalid |= self.depth > 1

    def handle_endtag(self, tag):
        if tag == "form":
            self.depth -= 1
            self.invalid |= self.depth < 0


class CampaignOperationsTest(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        with app.app_context():
            campaign = Charity(slug="operations-test", name="Operations", max_number=10,
                               stripe_account_id="acct_operations")
            other = Charity(slug="operations-other", name="Another campaign", max_number=10)
            db.session.add_all([campaign, other])
            db.session.flush()
            e = Entry(charity_id=campaign.id, name="Sample", email="example@example.com",
                      number=4, payment_ref=1, stripe_account_id="acct_operations",
                      payment_intent_id="pi_operations", hold_amount_pence=1000)
            e2 = Entry(charity_id=other.id, name="Other", email="other@example.com",
                       number=6, payment_ref=1)
            db.session.add_all([e, e2])
            db.session.commit()
            self.entry_id, self.other_id = e.id, e2.id
            self.campaign_id, self.other_campaign_id = campaign.id, other.id
        self.addCleanup(self.remove_fixture)
        self.client = app.test_client()

    def remove_fixture(self):
        with app.app_context():
            Entry.query.filter(Entry.charity_id.in_([self.campaign_id, self.other_campaign_id])).delete()
            Charity.query.filter(Charity.id.in_([self.campaign_id, self.other_campaign_id])).delete()
            db.session.commit()

    def login(self, area):
        with self.client.session_transaction() as session:
            session.clear()
            if area == "admin":
                session["admin_ok"] = True
            else:
                session.update(partner_ok=True, partner_slug="operations-test", partner_charity_id=self.campaign_id)

    def test_earmark_filter_shows_configured_and_recorded_earmarks(self):
        for area, path in (("admin", "/admin/charity/operations-test/entries"),
                           ("partner", "/partner/operations-test/entries")):
            self.login(area)
            with patch("raffle_multi.get_connect_status"):
                page = self.client.get(path + "?earmark=obsolete").data
                self.assertNotIn(b"Earmark filter", page)
                self.assertIn(b"Sample", page)
                with app.app_context():
                    campaign = db.session.get(Charity, self.campaign_id)
                    campaign.earmark_enabled = True
                    campaign.earmark_options_json = '["School fund"]'
                    db.session.get(Entry, self.entry_id).earmark_arm = "Historic donation"
                    db.session.commit()
                page = self.client.get(path).data
                self.assertIn(b"Earmark filter", page)
                self.assertIn(b'data-label="Earmark">Historic donation', page)
                self.assertIn(b'value="School fund"', page)
                self.assertIn(b'value="Historic donation"', page)
                self.assertNotIn(b"Sample", self.client.get(path + "?earmark=School+fund").data)
                with app.app_context():
                    campaign = db.session.get(Charity, self.campaign_id)
                    campaign.earmark_enabled = False
                    campaign.earmark_options_json = None
                    db.session.get(Entry, self.entry_id).earmark_arm = None
                    db.session.commit()

    def test_entry_forms_actions_and_campaign_isolation(self):
        for area, page in (("admin", "/admin/charity/operations-test/entries"),
                           ("partner", "/partner/operations-test/entries")):
            self.login(area)
            with patch("raffle_multi.get_connect_status"):
                html = self.client.get(page).get_data(as_text=True)
            parser = FormParser()
            parser.feed(html)
            self.assertFalse(parser.invalid)
            self.assertEqual(parser.depth, 0)
            self.assertIn('<td role="cell" data-label="ID">1</td>', html)
            self.assertIn("Tickets sold", html)
            self.assertIn("Tickets left", html)
            self.assertNotIn("Total raise", html)
            self.assertNotIn("1.8% Stripe fee", html)
            with app.app_context():
                db.session.get(Entry, self.entry_id).auto_capture_intent = "pi_operations"
                db.session.commit()
            with patch("raffle_multi.stripe.PaymentIntent.capture") as capture:
                for _ in range(2):
                    marked = self.client.post(f"/admin/entry/{self.entry_id}/toggle-paid", data={"paid": "1"})
                    self.assertEqual(marked.status_code, 302)
                capture.assert_not_called()
            with app.app_context():
                entry = db.session.get(Entry, self.entry_id)
                self.assertTrue(entry.entries_paid)
                self.assertFalse(entry.paid)
                self.assertIsNone(entry.donation_amount_pence)
            self.client.post(page + "/bulk?next=" + page + "?filter=unpaid",
                             data={"action": "mark_unpaid", "ids": str(self.entry_id)})
            self.client.post(page + "/bulk", data={"action": "mark_paid", "ids": str(self.other_id)})
            with app.app_context():
                self.assertFalse(db.session.get(Entry, self.entry_id).entries_paid)
                self.assertFalse(db.session.get(Entry, self.other_id).entries_paid)

    def test_admin_add_entry_accepts_a_specific_number(self):
        self.login("admin")
        path = "/admin/charity/operations-test/entries/new"
        fields = {"name": "Manual entry", "email": "manual@example.com", "number": "10"}
        self.assertEqual(self.client.post(path, data=fields).status_code, 302)
        with app.app_context():
            entry = Entry.query.filter_by(charity_id=self.campaign_id, number=10).one()
            self.assertEqual(entry.email, fields["email"])
        self.assertIn(b"That number is already taken", self.client.post(path, data=fields).data)

    def test_past_campaign_blocks_new_entries_in_all_entry_forms(self):
        slug = "operations-test"
        public = f"/{slug}"
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.campaign_status = "live"
            campaign.show_in_past = True
            db.session.commit()
        details = {"name": "Late entry", "email": "late@example.com", "phone": "07700900123", "number": "10"}
        page = self.client.get(public).data
        self.assertIn(b'<strong role="status">This campaign has ended</strong>', page)
        self.assertEqual(self.client.post(public, data=details).location, public)
        with self.client.session_transaction() as session:
            self.assertNotIn("pending_entry", session)
            session["pending_entry"] = {"slug": slug, "hold_checkout_id": "cs_test_archived"}
        with patch("raffle_multi.stripe.checkout.Session.create") as create:
            self.assertEqual(self.client.post(public + "/start-hold").location, public)
            create.assert_not_called()
        with patch("raffle_multi.stripe.checkout.Session.retrieve", return_value={
            "payment_intent": {"id": "pi_late", "status": "requires_capture", "amount": 1000}
        }), patch("raffle_multi.stripe.PaymentIntent.cancel") as cancel:
            self.assertEqual(self.client.get(public + "/hold-success?session_id=cs_test_archived").location, public)
            cancel.assert_called_once_with("pi_late", stripe_account="acct_operations")
        for role, path in (("admin", f"/admin/charity/{slug}/entries/new"),
                           ("partner", f"/partner/{slug}/entries/new")):
            self.login(role)
            self.assertEqual(self.client.post(path, data=details).status_code, 302)
        with app.app_context():
            self.assertEqual(Entry.query.filter_by(charity_id=self.campaign_id).count(), 1)

    def test_campaign_identity_and_bold_currency_on_authorisation(self):
        with self.client.session_transaction() as session:
            session["pending_entry"] = {"slug": "operations-test", "hold_amount_pence": 1000}
        page = self.client.get("/operations-test/authorise").data
        self.assertIn(b'<p class="campaign-name">Operations</p>', page)
        self.assertIn(b'<strong>&pound;10</strong>', page)

    def test_inventory_dashboard_permissions_and_counts(self):
        self.login("admin")
        admin = self.client.get("/admin/charity/operations-test/entries").data
        self.assertIn(b"Download taken/ available numbers", admin)
        self.assertEqual(self.client.get("/admin/campaign/operations-test/live").status_code, 200)
        report = self.client.get("/admin/campaign/operations-test/numbers.csv").data
        self.assertIn(b"Numbers taken,Numbers available\r\n4,1\r\n", report)
        self.login("partner")
        with app.app_context():
            entry = db.session.get(Entry, self.entry_id)
            entry.paid = True
            entry.donation_amount_pence = 1234
            db.session.commit()
        root = "/partner/campaign/operations-test"
        self.assertEqual(self.client.get(root + "/live/status").status_code, 403)
        self.assertEqual(self.client.get(root + "/live").status_code, 403)
        self.assertEqual(self.client.get("/partner/campaign/operations-other/numbers.csv").status_code, 403)
        self.assertIn(b"Numbers taken,Numbers available", self.client.get(root + "/numbers.csv").data)
        with app.app_context():
            db.session.get(Charity, self.campaign_id).partner_dashboard_enabled = True
            db.session.commit()
        self.assertEqual(self.client.get(root + "/live").status_code, 200)
        status = self.client.get(root + "/live/status").json
        self.assertEqual((status["taken"], status["sold"], status["total"]), ([4], 1, 10))
        self.assertNotIn(4, status["available"])

    def test_auto_capture_only_on_post_and_once(self):
        with app.app_context():
            db.session.get(Entry, self.entry_id).auto_capture_intent = "pi_operations"
            db.session.commit()
        with self.client.session_transaction() as session:
            session["reveal_entry_id"] = self.entry_id
            session[f"auto_reveal_{self.entry_id}"] = "token"
        path = f"/api/reveal-number/{self.entry_id}"
        authorised = dict(id="pi_operations", currency="gbp", status="requires_capture", amount_capturable=1000)
        settled = dict(id="pi_operations", currency="gbp", status="succeeded", amount_received=400,
                       latest_charge={"receipt_url": "https://example.com/receipt"})
        with patch("raffle_multi.stripe.PaymentIntent.retrieve", return_value=authorised), \
             patch("raffle_multi.stripe.PaymentIntent.capture", return_value=settled) as capture, \
             patch("raffle_multi.stripe.Charge.list") as charges:
            self.assertEqual(self.client.get(path).status_code, 405)
            self.assertEqual(self.client.post(path).status_code, 403)
            capture.assert_not_called()
            for _ in range(2):
                response = self.client.post(path, headers={"X-Reveal-Token": "token"})
                self.assertEqual(response.json["ticket_number"], 4)
            capture.assert_called_once_with("pi_operations", amount_to_capture=400, expand=["latest_charge"],
                                            stripe_account="acct_operations", idempotency_key="reveal-pi_operations")
            confirmation = self.client.post(f"/confirm-payment/{self.entry_id}", follow_redirects=True)
            self.assertIn(b"Confirmed Donation", confirmation.data)
            self.assertIn(b'id="confetti-canvas"', confirmation.data)
            self.assertEqual(capture.call_count, 1)
            self.assertIn(b"https://example.com/receipt", confirmation.data)
            charges.assert_not_called()

    def test_manual_reveal_never_captures_and_confirmation_captures_ticket_number(self):
        with self.client.session_transaction() as session:
            session["reveal_entry_id"] = self.entry_id
        settled = {"latest_charge": {"receipt_url": "https://example.com/receipt"}}
        with patch("raffle_multi.stripe.PaymentIntent.capture", return_value=settled) as capture, \
             patch("raffle_multi.stripe.PaymentIntent.modify") as modify, \
             patch("raffle_multi.stripe.Charge.list") as charges:
            self.assertEqual(self.client.get(f"/api/reveal-number/{self.entry_id}").json["ticket_number"], 4)
            capture.assert_not_called()
            confirmation = self.client.post(f"/confirm-payment/{self.entry_id}")
            self.assertEqual(confirmation.status_code, 200)
            self.assertIn(b"https://example.com/receipt", confirmation.data)
            capture.assert_called_once_with("pi_operations", amount_to_capture=400,
                                            expand=["latest_charge"], stripe_account="acct_operations")
            modify.assert_not_called()
            charges.assert_not_called()

    def test_multiple_questions_track_only_incorrect_attempts(self):
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.skill_enabled = True
            campaign.skill_question = "First?"
            campaign.skill_answers_json = '["A", "B"]'
            campaign.skill_correct_answer = "A"
            campaign.extra_skill_questions_json = '[{"question":"Second?","answers":["C","D"],"correct":"D"}]'
            db.session.commit()
        with self.client.session_transaction() as session:
            session["pending_entry"] = {"slug": "operations-test"}
        path = "/operations-test/skill"
        page = self.client.get(path)
        self.assertIn(b"First?", page.data)
        self.assertIn(b"Second?", page.data)
        with self.client.session_transaction() as session:
            token = session["multi_skill_progress"]["seed"]
        response = self.client.post(path, data={"quiz_token": token, "answer_0": "A", "answer_1": "C"})
        self.assertIn(b"Answered correctly", response.data)
        self.assertIn(b"This is your last attempt", response.data)
        self.assertNotIn(b"Attempts remaining", response.data)
        response = self.client.post(path, data={"quiz_token": token, "answer_1": "D"})
        self.assertTrue(response.location.endswith("/authorise"))

    def test_two_checkout_tabs_keep_their_own_quiz_and_hold(self):
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.campaign_status = "live"
            campaign.skill_enabled = True
            campaign.skill_question = "First?"
            campaign.skill_answers_json = '["A", "B"]'
            campaign.skill_correct_answer = "A"
            campaign.extra_skill_questions_json = '[{"question":"Second?","answers":["C","D"],"correct":"D"}]'
            db.session.commit()
        campaign_url = "/operations-test"
        attempts = []
        for name in ("First supporter", "Second supporter"):
            email = name.replace(" ", ".") + "@example.com"
            start = self.client.post(campaign_url, data={"name": name, "email": email, "phone": "07700900123"})
            path = start.location
            key = parse_qs(urlsplit(path).query)["attempt"][0]
            self.assertIn("HttpOnly", start.headers["Set-Cookie"])
            self.assertEqual(start.headers["Referrer-Policy"], "same-origin")
            quiz = self.client.get(path)
            token = re.search(rb'name="quiz_token" value="([^"]+)"', quiz.data)[1].decode()
            attempts.append((path, key, token, email))
        self.assertNotEqual(attempts[0][1], attempts[1][1])
        self.assertNotEqual(attempts[0][2], attempts[1][2])
        self.assertEqual(app.test_client().get(attempts[0][0]).location, campaign_url)

        sessions = {}
        returns = []

        def create_checkout(**values):
            checkout_id = f"cs_test_tab_{len(sessions)}"
            sessions[checkout_id] = {"payment_intent": {
                "id": f"pi_tab_{len(sessions)}", "status": "requires_capture", "amount": 1000,
            }}
            returns.append(values["success_url"].replace("{CHECKOUT_SESSION_ID}", checkout_id))
            return SimpleNamespace(id=checkout_id, url="https://example.com/checkout")

        with (
            patch("raffle_multi.stripe.checkout.Session.create", side_effect=create_checkout) as create,
            patch("raffle_multi.stripe.checkout.Session.retrieve",
                  side_effect=lambda checkout_id, **options: sessions[checkout_id]),
        ):
            for path, key, token, email in attempts:
                response = self.client.post(path, data={"quiz_token": token, "answer_0": "A", "answer_1": "D"})
                self.assertEqual(response.location, f"{campaign_url}/authorise?attempt={key}")
                review = self.client.get(response.location)
                start_hold = f"{campaign_url}/start-hold?attempt={key}"
                self.assertIn(f'action="{start_hold}"'.encode(), review.data)
                self.assertEqual(self.client.post(start_hold).location, "https://example.com/checkout")
                self.assertEqual(create.call_args.kwargs["customer_email"], email)
            for url in reversed(returns):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"<strong>&pound;<span id='hold-amt'>", response.data)

        with app.app_context():
            entries = [Entry.query.filter_by(payment_intent_id=f"pi_tab_{index}").one() for index in range(2)]
            self.assertEqual([entry.email for entry in entries], [attempt[3] for attempt in attempts])
            entry_ids = [entry.id for entry in entries]
        for entry_id, (_, key, _, _) in zip(entry_ids, attempts):
            self.assertEqual(self.client.get(f"/api/reveal-number/{entry_id}?attempt={key}").status_code, 200)
        self.assertEqual(self.client.get(f"/api/reveal-number/{entry_ids[0]}?attempt={attempts[1][1]}").status_code, 403)

    def test_ended_and_sold_out_campaigns_replace_countdown(self):
        path = "/operations-test"
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.draw_at = datetime(2025, 1, 1)
            db.session.commit()
        page = self.client.get(path).data
        self.assertIn(b'<strong role="status">This campaign has ended</strong>', page)
        self.assertNotIn(b'class="countdown-timer" data-target', page)
        self.assertEqual(self.client.post(path).status_code, 302)
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.draw_at = None
            campaign.campaign_status = "sold_out"
            db.session.commit()
        self.assertIn(b'<strong class="campaign-status-chip" role="status">Sold out</strong>', self.client.get(path).data)

    def test_manual_sold_out_fills_progress_without_altering_inventory(self):
        with self.client.session_transaction() as session:
            session["admin_ok"] = True
        path = "/operations-test"
        response = self.client.post("/admin/charity/operations-test/status", data={"status": "sold_out"})
        self.assertEqual(response.status_code, 302)
        homepage = self.client.get("/").data
        self.assertIn(b'<button class="btn" type="button" disabled>Sold Out</button>', homepage)
        self.assertIn(b'class="progress-fill" style="width: 100%;"', homepage)
        self.assertNotIn(b'href="/operations-test">View campaign</a>', homepage)

        campaign = self.client.get(path).data
        self.assertIn(b'<i style="width:100%"></i>', campaign)
        self.assertIn(b'1 / 10 (10%)', campaign)
        self.assertLess(campaign.index(b'class="campaign-soldout-status"'), campaign.index(b'class="campaign-name"'))

    def test_archive_lists_only_past_campaigns_and_reuses_contact_form(self):
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.show_in_past = True
            campaign.tile_about = "Saved archive description"
            db.session.commit()
        page = self.client.get("/past-campaigns")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"GetMyNumber Past Campaigns", page.data)
        self.assertIn(b"Saved archive description", page.data)
        self.assertIn(b'href="/operations-test">View Past Campaign</a>', page.data)
        self.assertNotIn(b'href="/operations-other">View Past Campaign</a>', page.data)
        self.assertIn(b'href="#contact-us">contact us</a>', page.data)
        self.assertIn(b'id="contact-us"', page.data)
        self.assertIn(b'type="tel" name="phone"', page.data)
        with self.client.session_transaction() as session:
            token = session["contact_token"]
        form = dict(token=token, first_name="Test", last_name="User",
                    email="test@example.com", phone="+44 7700 900123", message="Campaign enquiry")
        with patch("raffle_multi.send_contact_message") as send:
            response = self.client.post("/past-campaigns", data=form)
            self.assertEqual(response.status_code, 302)
            self.assertTrue(response.location.endswith("/past-campaigns#contact-us"))
            send.assert_called_once()
            self.assertEqual(send.call_args.args[0]["phone"], "+44 7700 900123")

    def test_homepage_uses_the_gmn_favicon(self):
        self.assertIn(b'rel="icon" type="image/png" sizes="128x128" href="/gmn-icon.png"', self.client.get("/").data)
        live_homepage = self.client.get("/", base_url="https://getmynumber.co.uk").data
        self.assertIn(b'"logo": "https://getmynumber.co.uk/gmn-icon.png"', live_homepage)
        self.assertIn(b'property="og:image" content="https://getmynumber.co.uk/gmn-icon.png"', live_homepage)
        with self.client.get("/gmn-icon.png", headers={"Referer": "https://www.google.com/"}) as icon:
            self.assertEqual(icon.status_code, 200)
            self.assertEqual(icon.mimetype, "image/png")
            self.assertTrue(icon.data.startswith(bytes.fromhex("89504e470d0a1a0a")))
        self.assertEqual(self.client.get("/favicon.ico").location, "/gmn-icon.png")
        legacy = self.client.get("/site-logo.png")
        self.assertEqual(legacy.status_code, 301)
        self.assertEqual(legacy.location, "/gmn-icon.png")

    def test_contact_validates_and_calls_mail_provider_once(self):
        page = self.client.get("/contact").data
        self.assertIn(b"Contact Us", page)
        self.assertIn(b'type="tel" name="phone"', page)
        with self.client.session_transaction() as session:
            token = session["contact_token"]
        with patch("raffle_multi.send_contact_message") as send:
            form = dict(token=token, first_name="Test", last_name="User",
                        email="test@example.com", message="Hello")
            self.assertEqual(self.client.post("/contact", data={**form, "email": "bad"}).status_code, 400)
            send.assert_not_called()
            self.assertEqual(self.client.post("/contact", data=form).status_code, 302)
            send.assert_called_once()
            self.assertEqual(send.call_args.args[0]["phone"], "")

    def test_legacy_entry_reference_is_backfilled_without_changing_existing_ids(self):
        with app.app_context():
            db.session.get(Entry, self.entry_id).payment_ref = None
            db.session.commit()
            migrate_campaign_features()
            migrate_campaign_features()
            self.assertEqual(db.session.get(Entry, self.entry_id).payment_ref, 1)
            self.assertEqual(db.session.get(Entry, self.other_id).payment_ref, 1)

    def test_campaign_help_links_point_to_the_homepage_guide(self):
        homepage = self.client.get("/").data
        self.assertIn(b'id="how-it-works"', homepage)
        self.assertIn(b'href="/#how-it-works">How It Works</a>', homepage)
        campaign = self.client.get("/operations-test").data
        self.assertEqual(campaign.count(b'href="/#how-it-works">How It Works</a>'), 3)

    def test_campaign_terms_and_past_section(self):
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.show_in_past = True
            campaign.tile_about = '<p>Original homepage description</p>'
            campaign.page_about = '<p>Existing campaign description</p>'
            campaign.campaign_terms_enabled = True
            campaign.campaign_terms_html = '<ul><li><strong>Draw rules</strong></li></ul><img src=x onerror=alert(1)>'
            db.session.commit()
        page = self.client.get("/operations-test").data
        self.assertLess(page.index(b"Tickets Claimed"), page.index(b"Campaign-specific terms and conditions"))
        self.assertIn(b"<strong>Draw rules</strong>", page)
        self.assertNotIn(b"onerror=alert", page)
        homepage = self.client.get("/").data
        self.assertIn(b"Past Campaigns", homepage)
        self.assertIn(b'id="past-tiles"', homepage)
        self.assertIn(b'href="/past-campaigns">View Past Campaigns</a>', homepage)
        self.assertIn(b'class="tiles-grid" id="past-tiles"', homepage)
        self.assertNotIn(b'id="past-previous"', homepage)
        self.assertIn(b'<button class="btn" type="button" disabled>Ended</button>', homepage)
        self.assertIn(b"Original homepage description", homepage)
        self.assertNotIn(b"Existing campaign description", homepage)
        with app.app_context():
            campaign = db.session.get(Charity, self.campaign_id)
            campaign.tile_about = '<p><br></p>'
            db.session.commit()
        homepage = self.client.get("/").data
        self.assertNotIn(b"Original homepage description", homepage)
        self.assertNotIn(b"Existing campaign description", homepage)
        self.assertNotIn(b"View the campaign to learn about this fundraiser.", homepage)

    def test_auto_capture_reconciles_lost_response_without_recharging(self):
        with app.app_context():
            entry = db.session.get(Entry, self.entry_id)
            entry.auto_capture_intent = "pi_operations"
            db.session.commit()
        with self.client.session_transaction() as session:
            session["reveal_entry_id"] = self.entry_id
            session[f"auto_reveal_{self.entry_id}"] = "token"
        path = f"/api/reveal-number/{self.entry_id}"
        headers = {"X-Reveal-Token": "token"}
        wrong = dict(id="pi_operations", currency="gbp", status="succeeded", amount_received=1000)
        settled = {**wrong, "amount_received": 400}
        with patch("raffle_multi.stripe.PaymentIntent.retrieve", side_effect=[wrong, settled]), \
             patch("raffle_multi.stripe.PaymentIntent.capture") as capture:
            self.assertEqual(self.client.post(path, headers=headers).status_code, 409)
            self.assertEqual(self.client.post(path, headers=headers).status_code, 200)
            capture.assert_not_called()
