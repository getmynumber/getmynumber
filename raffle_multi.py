# raffle_multi.py — multi-charity raffle (single file, polished UI, embedded logo for /thekehilla)
# ----------------------------------------------------------------------
# Features:
# - Public per-charity raffle pages with progress bar & polished design
# - Admin (env-guarded): add/edit charities, entries log (filters), CSV export, bulk mark-paid/unpaid/delete, partner user mgmt
# - Partner (per charity): login, entries list, add/edit/delete, bulk actions (restricted to own charity)
# - DB: SQLite (./instance/raffle.db) by default or Postgres via DATABASE_URL
# - Light auto-migration for Entry.paid / Entry.paid_at columns
# - Embedded logo ONLY on /thekehilla via KEHILLA_LOGO_DATA_URI (replace with your PNG/JPG base64 when ready)

from flask import (
    Flask, render_template_string, request, redirect,
    url_for, session, flash, abort, Response, send_file, jsonify, g
)
from flask.sessions import SecureCookieSession
from itsdangerous import BadData, URLSafeTimedSerializer
import os, random, csv, io, json
import logging
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import UniqueConstraint, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.hybrid import hybrid_property
from werkzeug.security import generate_password_hash, check_password_hash
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from markupsafe import Markup

import base64
from urllib.request import Request, urlopen
from hmac import compare_digest
from hashlib import sha256
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from itertools import zip_longest
import re

import stripe
import bleach
from bleach.css_sanitizer import CSSSanitizer

# Stripe config
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "")
STRIPE_PUBLISHABLE_KEY = os.getenv("STRIPE_PUBLISHABLE_KEY", "")

if STRIPE_SECRET_KEY:
    stripe.api_key = STRIPE_SECRET_KEY

CONTACT_EMAIL = "getmynumberfundraise@gmail.com"

POSTAL_ENTRY_ADDRESS = "Unit 163240, PO Box 7169, Poole, BH15 9EL, United Kingdom"

# Amount to temporarily hold on the card (in pence) – e.g. 1000 = £10
HOLD_AMOUNT_PENCE = 20000



# ====== CONFIG ================================================================

app = Flask(__name__)
_secret = os.getenv("FLASK_SECRET_KEY", "")
if not _secret:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is not set!")
app.config["SECRET_KEY"] = _secret
app.permanent_session_lifetime = timedelta(minutes=30)

DB_URL = os.getenv("DATABASE_URL")
if DB_URL:
    DB_URL = DB_URL.replace("postgres://", "postgresql://")
    app.config["SQLALCHEMY_DATABASE_URI"] = DB_URL
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    INSTANCE = os.path.join(BASE_DIR, "instance")
    os.makedirs(INSTANCE, exist_ok=True)
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(INSTANCE,'raffle.db')}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# --- Hotlink protection (lightweight) ---
# Blocks other domains from embedding your image/static files directly.
# Note: This only affects files served by YOUR app (e.g. /static/... or *.png endpoints).
ALLOWED_HOTLINK_HOSTS = set(
    h.strip().lower()
    for h in os.getenv("HOTLINK_ALLOWED_HOSTS", "").split(",")
    if h.strip()
)

def _same_site_referer_ok() -> bool:
    ref = request.headers.get("Referer", "")
    if not ref:
        # If no Referer, allow (some browsers/extensions strip it)
        return True
    try:
        ref_host = (urlparse(ref).netloc or "").lower()
        host = (request.host or "").lower()
        # allow same host or explicitly allowed hosts
        return (ref_host == host) or (ref_host in ALLOWED_HOTLINK_HOSTS)
    except Exception:
        return True

@app.before_request
def block_hotlinking():
    path = (request.path or "").lower()
    if path in ("/gmn-icon.png", "/favicon.ico", "/site-logo.png"):
        return  # Public brand assets are also fetched by search and link previews.

    # Only apply to likely "asset" paths
    is_asset = (
        path.startswith("/static/")
        or path.endswith(".png") or path.endswith(".jpg") or path.endswith(".jpeg")
        or path.endswith(".gif") or path.endswith(".webp") or path.endswith(".svg")
        or path.endswith(".ico")
    )

    if is_asset and not _same_site_referer_ok():
        # Return 403 to stop hotlinking
        return ("Hotlinking not allowed.", 403)

@app.before_request
def auto_apply_campaign_schedules():
    if request.endpoint == "admin_campaign_demo":
        return
    # Run schedules on every request.
    # We intentionally check due dates in Python, not inside the SQL filter,
    # because SQLite/Postgres can store/compare naive datetimes differently.
    try:
        due = Charity.query.filter(
            db.or_(
                Charity.auto_live_enabled == True,
                Charity.auto_end_enabled == True,
            )
        ).all()

        changed = False

        for c in due:
            before = (
                c.campaign_status,
                c.is_live,
                c.is_sold_out,
                c.is_coming_soon,
                c.auto_live_enabled,
                c.auto_end_enabled,
            )

            apply_scheduled_status_updates(c)

            after = (
                c.campaign_status,
                c.is_live,
                c.is_sold_out,
                c.is_coming_soon,
                c.auto_live_enabled,
                c.auto_end_enabled,
            )

            if after != before:
                changed = True

        if changed:
            db.session.commit()

    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Auto campaign schedule update failed: {e}")

# --- Security headers (CSP, etc.) ---
@app.after_request
def add_security_headers(resp):
    if request.endpoint == "admin_campaign_demo":
        resp.headers["Cache-Control"] = "no-store"
    # IMPORTANT: Because your app uses inline <style> / <script> inside LAYOUT,
    # we must allow 'unsafe-inline'. If you later move scripts/styles to files,
    # you can tighten this significantly.

    csp = [
        "default-src 'self'",
        # Allow Stripe + DMCA + Confetti scripts
        "script-src 'self' 'unsafe-inline' https://js.stripe.com https://images.dmca.com https://cdn.jsdelivr.net",
        # Allow web-workers for canvas-confetti (useWorker: true)
        "worker-src 'self' blob:",
        # Allow inline CSS (your LAYOUT uses inline styles) + optional Google fonts if you ever add later
        "style-src 'self' 'unsafe-inline'",
        # Images: self + data: (for embedded images) + DMCA badge host
        "img-src 'self' data: https://images.dmca.com",
        # Stripe API calls
        "connect-src 'self' https://api.stripe.com",
        # Stripe may open in frame/popup flows depending on product; safe to allow Stripe frames
        "frame-src 'self' https://js.stripe.com https://hooks.stripe.com",
        # Prevent your site being iframed by others
        "frame-ancestors 'self'",
        # Lock down base-uri
        "base-uri 'self'",
    ]

    if request.endpoint == "embedded_payment" and embedded_checkout_enabled():
        stripe_sources = {
            "script-src": "https://checkout.stripe.com https://*.js.stripe.com",
            "frame-src": "https://checkout.stripe.com https://*.js.stripe.com https://link.com https://*.link.com",
            "connect-src": "https://checkout.stripe.com https://link.com https://*.link.com",
            "img-src": "https://*.stripe.com https://*.link.com",
        }
        csp = [f"{directive} {stripe_sources[directive.split()[0]]}"
               if directive.split()[0] in stripe_sources else directive for directive in csp]
    resp.headers["Content-Security-Policy"] = "; ".join(csp)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # Clickjacking protection (extra)
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"

    return resp

def _load_text_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return (f.read() or "").strip()
    except Exception:
        return ""

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

KEHILLA_LOGO_DATA_URI = _load_text_file(
    os.path.join(BASE_DIR, "kehilla_logo_data_uri.txt")
)

SITE_LOGO_DATA_URI = _load_text_file(
    os.path.join(BASE_DIR, "getmynumber_logo_data_uri.txt")
) or (os.environ.get("SITE_LOGO_DATA_URI", "") or "").strip()

# If the file contains raw base64 (no data: prefix), convert to a proper data URI
if SITE_LOGO_DATA_URI:
    SITE_LOGO_DATA_URI = SITE_LOGO_DATA_URI.strip().strip('"').strip("'")
    if not SITE_LOGO_DATA_URI.startswith("data:"):
        SITE_LOGO_DATA_URI = "data:image/png;base64," + SITE_LOGO_DATA_URI

def _site_logo_png_bytes():
    """Return PNG bytes for the site logo from SITE_LOGO_DATA_URI (data URI or raw base64)."""
    if not SITE_LOGO_DATA_URI:
        return None

    s = (SITE_LOGO_DATA_URI or "").strip().strip('"').strip("'")
    if not s:
        return None

    # data:image/png;base64,....
    if s.startswith("data:"):
        try:
            _, b64 = s.split(",", 1)
        except ValueError:
            return None
    else:
        # raw base64
        b64 = s

    try:
        return base64.b64decode(b64)
    except Exception:
        return None

# ====== MODELS ================================================================

class Charity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(80), unique=True, nullable=False)        # URL slug
    name = db.Column(db.String(200), nullable=False)
    donation_url = db.Column(db.String(500), nullable=True)
    max_number = db.Column(db.Integer, nullable=False, default=500)     # 1..max
    draw_at = db.Column(db.DateTime, nullable=True)   # raffle draw date/time (optional)
    auto_live_enabled = db.Column(db.Boolean, nullable=False, default=False)
    auto_live_at = db.Column(db.DateTime, nullable=True)
    auto_end_enabled = db.Column(db.Boolean, nullable=False, default=False)
    auto_end_at = db.Column(db.DateTime, nullable=True)
    is_live = db.Column(db.Boolean, nullable=False, default=True)  # campaign on/off
    logo_data = db.Column(db.Text, nullable=True)  # data URI for uploaded logo
    poster_data = db.Column(db.Text, nullable=True)  # data URI for optional campaign poster
    tile_about = db.Column(db.Text, nullable=True)   # short 1–2 sentence “about” for homepage tile
    home_rank = db.Column(db.Integer, nullable=False, default=0)
    page_about = db.Column(db.Text, nullable=True)
    prizes_json = db.Column(db.Text, nullable=True)  # JSON array of prizes (strings)
    campaign_status = db.Column(db.String(20), nullable=False, default="live")    
    hold_amount_pence = db.Column(db.Integer, nullable=False, default=20000)
    fixed_price_enabled = db.Column(db.Boolean, nullable=False, default=False)
    hide_ticket_sales = db.Column(db.Boolean, nullable=False, default=False)
    fixed_ticket_price_pence = db.Column(db.Integer, nullable=False, default=0)
    is_sold_out = db.Column(db.Boolean, nullable=False, default=False)
    is_coming_soon = db.Column(db.Boolean, nullable=False, default=False)
    partner_dashboard_enabled = db.Column(db.Boolean, nullable=False, default=False)
    campaign_terms_enabled = db.Column(db.Boolean, nullable=False, default=False)
    campaign_terms_html = db.Column(db.Text)
    extra_skill_questions_json = db.Column(db.Text)
    auto_capture_enabled = db.Column(db.Boolean, nullable=False, default=False)
    show_in_past = db.Column(db.Boolean, nullable=False, default=False)
    winner_name = db.Column(db.String(160))
    max_tickets_per_order = db.Column(db.Integer, nullable=False, default=1)
    charity_receipt_enabled = db.Column(db.Boolean, nullable=False, default=False)
    charity_receipt_email = db.Column(db.String(254))
    entrant_receipt_message = db.Column(db.Text)
    free_entry_enabled = db.Column(db.Boolean, nullable=False, default=False)
    postal_entry_enabled = db.Column(db.Boolean, nullable=False, default=False)
    optional_donation_enabled = db.Column(db.Boolean, nullable=False, default=False)
    continue_without_donating_enabled = db.Column(db.Boolean, nullable=False, default=False)
    earmark_enabled = db.Column(db.Boolean, nullable=False, default=False)
    earmark_options_json = db.Column(db.Text, nullable=True)  # JSON list of strings
    # ===== Skill-based entry (optional) =====
    skill_enabled = db.Column(db.Boolean, nullable=False, default=False)
    skill_question = db.Column(db.Text, nullable=True)
    skill_image_data = db.Column(db.Text, nullable=True)
    skill_answers_json = db.Column(db.Text, nullable=True)
    skill_correct_answer = db.Column(db.Text, nullable=True)
    # How many options to show on the frontend (default 4)
    skill_display_count = db.Column(db.Integer, nullable=False, default=4)
    # ===== Stripe Connect (per-charity payouts) =====
    stripe_account_id = db.Column(db.String(64), nullable=True)  # e.g. acct_123...

class Entry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    charity_id = db.Column(db.Integer, db.ForeignKey("charity.id"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(40))
    number = db.Column(db.Integer, nullable=False)
    earmark_arm = db.Column(db.String(255), nullable=True)  # optional earmark choice
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    paid = db.Column(db.Boolean, nullable=False, default=False)
    paid_at = db.Column(db.DateTime, nullable=True)
    entries_paid_override = db.Column(db.Boolean)
    entries_paid_override_at = db.Column(db.DateTime)
    payment_intent_id = db.Column(db.String(255))   # ← NEW
    stripe_account_id = db.Column(db.String(64), nullable=True)  # snapshot of charity acct at time of hold
    hold_amount_pence = db.Column(db.Integer, nullable=True)  # authorised hold amount for this entry
    payment_ref = db.Column(db.Integer, nullable=True)
    ticket_order_token = db.Column(db.String(32), db.ForeignKey("ticket_order.token"), index=True)
    number_display_pending = db.Column(db.Boolean, nullable=False, default=False)
    donation_amount_pence = db.Column(db.Integer)
    auto_capture_intent = db.Column(db.String(255))
    receipt_url = db.Column(db.String(500), nullable=True)

    __table_args__ = (
        UniqueConstraint("charity_id", "number", name="uq_charity_number"),
        UniqueConstraint("charity_id", "payment_ref", name="uq_charity_paymentref"),
    )
    charity = db.relationship("Charity", backref="entries")

    @hybrid_property
    def entries_paid(self):
        return self.paid if self.entries_paid_override is None else self.entries_paid_override

    @entries_paid.expression
    def entries_paid(cls):
        return db.func.coalesce(cls.entries_paid_override, cls.paid)

    @property
    def entries_paid_at(self):
        return self.paid_at if self.entries_paid_override is None else self.entries_paid_override_at

    def set_entries_paid(self, paid, at):
        if self.entries_paid == paid:
            return
        if self.payment_intent_id:
            self.entries_paid_override = paid
            self.entries_paid_override_at = at if paid else None
        else:
            self.paid = paid
            self.paid_at = at if paid else None


class FixedCheckout(db.Model):
    token = db.Column(db.String(32), primary_key=True)
    entry_id = db.Column(db.Integer, db.ForeignKey("entry.id", ondelete="CASCADE"), unique=True)
    amount_pence = db.Column(db.Integer, nullable=False)
    stripe_account_id = db.Column(db.String(64), nullable=False)

    entry = db.relationship("Entry")


class TicketOrder(db.Model):
    token = db.Column(db.String(32), primary_key=True)
    charity_id = db.Column(db.Integer, db.ForeignKey("charity.id"), nullable=False)
    stripe_account_id = db.Column(db.String(64), nullable=False)
    mode = db.Column(db.String(12), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    unit_pence = db.Column(db.Integer, nullable=False)
    checkout_expires_at = db.Column(db.Integer, nullable=False)
    numbers_json = db.Column(db.Text, nullable=False)
    payment_intent_id = db.Column(db.String(255), unique=True)
    capture_pence = db.Column(db.Integer)
    state = db.Column(db.String(12), nullable=False, default="reserved")
    receipt_url = db.Column(db.String(500))
    optional_donation = db.Column(db.Boolean, nullable=False, default=False)
    allow_zero = db.Column(db.Boolean, nullable=False, default=False)

    charity = db.relationship("Charity")


class CharityReceipt(db.Model):
    payment_intent_id = db.Column(db.String(255), primary_key=True)
    stripe_account_id = db.Column(db.String(64), primary_key=True)
    recipient = db.Column(db.String(254), nullable=False)
    subject = db.Column(db.String(255), nullable=False)
    message = db.Column(db.Text, nullable=False)
    sent_at = db.Column(db.DateTime)


class EntrantReceipt(db.Model):
    payment_intent_id = db.Column(db.String(255), primary_key=True)
    stripe_account_id = db.Column(db.String(64), primary_key=True)
    payload = db.Column(db.Text, nullable=False)
    sent_at = db.Column(db.DateTime)


class CharityUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    charity_id = db.Column(db.Integer, db.ForeignKey("charity.id"), nullable=False, index=True)
    username = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    __table_args__ = (UniqueConstraint("charity_id", "username", name="uq_charityuser_char_user"),)
    charity = db.relationship("Charity", backref="users")

    def set_password(self, pw: str): self.password_hash = generate_password_hash(pw)
    def check_password(self, pw: str) -> bool: return check_password_hash(self.password_hash, pw)

# ====== LAYOUT / RENDER =======================================================
LAYOUT = """
<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#d7e9e8">
<title>{{ title or "Get My Number" }}</title>
<link rel="icon" type="image/png" sizes="128x128" href="{{ url_for('favicon_png') }}">
<link rel="apple-touch-icon" sizes="128x128" href="{{ url_for('favicon_png') }}">
<meta property="og:image" content="{{ url_for('favicon_png', _external=True) }}">
<meta name="twitter:image" content="{{ url_for('favicon_png', _external=True) }}">
<meta property="og:type" content="website">
<meta name="twitter:card" content="summary">
{% if request.endpoint == "home" and request.host in ("getmynumber.co.uk", "www.getmynumber.co.uk") %}
  <link rel="canonical" href="https://getmynumber.co.uk/">
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "Organization",
    "name": "GetMyNumber",
    "url": "https://getmynumber.co.uk/",
    "logo": "https://getmynumber.co.uk/gmn-icon.png"
  }
  </script>
{% endif %}
<meta name="color-scheme" content="light dark">
<style>
  :root{
    --bg:#f3fafc;
    --bg-soft:#e4f3f7;
    --card:#ffffff;
    --card-2:#f8feff;
    --text:#12313d;
    --muted:#6a8893;
    --brand:#00b8a9;
    --brand-2:#27c6d6;
    --ok:#1ea97a;
    --warn:#f5a623;
    --danger:#e94f37;
    --border:#cfe3ea;
    --shadow:0 18px 45px rgba(3,46,66,0.16);
    --radius:18px;
    --radius-sm:12px;
    --transition-fast:150ms ease-out;
  }

  *{box-sizing:border-box;margin:0;padding:0}

  html{scroll-padding-top:72px}

  html,body{
    min-height:100%;
    font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    background:
      radial-gradient(900px 700px at 0% 0%, #e0f7fa 0, transparent 60%),
      radial-gradient(900px 700px at 100% 0%, #d0f0f6 0, transparent 60%),
      var(--bg);
    color:var(--text);
  }

  a{
    color:var(--brand);
    text-decoration:none;
    transition:color var(--transition-fast), opacity var(--transition-fast);
  }
  a:hover{color:var(--brand);}
  a:focus:not(:focus-visible){outline:none}
  a:focus-visible{outline:2px solid #087a73;outline-offset:3px}
  :is(#live-campaigns,#how-it-works,#contact-us):focus{outline:none}

  .wrap{
    max-width:1100px;
    margin:0 auto;
    padding:0 18px 32px;
  }

  .nav{
    position:sticky;
    top:0;
    z-index:60;
    display:flex;
    align-items:center;
    justify-content:space-between;

    margin-top:0;

    margin-bottom:7px;
    padding:2px 24px;
    border-radius:0;

    background:#ffffff;
    border:0;
    border-bottom:1px solid var(--border);
    box-shadow:0 16px 35px rgba(3,46,66,0.15);
    backdrop-filter:blur(12px);
  }

  .flow-progress {
    margin: -10px 0 14px;
    padding: 0 12px;
  }

  .flow-progress-track {
    height: 10px;
    border-radius: 999px;
    background: rgba(207,227,234,0.75);
    overflow: hidden;
    border: 1px solid rgba(207,227,234,0.9);
  }
  .flow-progress-fill {
    height: 100%;
    width: 0%;
    background: linear-gradient(90deg, var(--brand), var(--brand-2));
  }

/* Narrow layout: keep the nav full width, but make progress + main card tighter */
.layout-narrow .flow-progress,
.layout-narrow .main-card{
  padding:22px 18px 0;   /* bottom padding removed so the soft-panel becomes the true bottom section */
  text-align:center;
}

/* Make entry bars span almost full width of the main card */
.layout-narrow .card form input[type="text"],
.layout-narrow .card form input[type="email"],
.layout-narrow .card form input[type="tel"]{
  width:100%;
  box-sizing:border-box;
}

/* Skill page: compact side-by-side actions */
.skill-actions{
  display:flex;
  justify-content:center;
  gap:12px;
  margin-top:14px;
  flex-wrap:wrap; /* safe on small screens */
}

/* Opt-out of full-width buttons for skill page */
.skill-actions .btn-skill{
  width:auto;              /* override .layout-narrow .btn{ width:100% } */
  padding:8px 18px;
  font-size:14px;
  border-radius:14px;
}

/* Progress bar should match card width cleanly */
.layout-narrow .flow-progress{
  padding:0;
}

/* Make the main card feel tighter and more "form-card" premium */
.layout-narrow .main-card{
  padding:22px 18px;
  text-align:center;
}

/* Make form elements align like the Stitch card */
.layout-narrow .main-card form{
  margin-top:12px;
}
.layout-narrow .main-card label{
  text-align:left;
}
.layout-narrow .main-card input{
  text-align:left;
}

.legal-title {
  margin-left: 0 !important;
  padding-left: 0 !important;
}

.legal-title {
  margin-bottom: 12px;
}

/* Force entry form labels + inputs left-aligned (Name / Email / Phone) */
.layout-narrow .card form label{
  text-align:left;
  align-items:flex-start;
}

.layout-narrow .card form input::placeholder{
  text-align:left;
}

/* Button same width as inputs */
.layout-narrow .main-card .btn{
  width:100%;
  justify-content:center;
}

/* Tickets Claimed = true bottom of the main card */
.soft-panel{
  margin-top:16px;

  /* stretch to card edges */
  margin-left:-18px;
  margin-right:-18px;

  /* pull to absolute bottom of card */
  margin-bottom:-22px;

  padding:16px 18px 20px;

  /* inherit card bottom rounding */
  border-radius:0 0 22px 22px;

  background: var(--card-2);

  /* clean divider from form */
  border:0;
  border-top:1px solid rgba(207,227,234,0.9);
}

  .banner-remaining{
  background: rgba(0,0,0,0.06);
  border: 1px solid rgba(0,0,0,0.08);
}

.flow-progress{
  margin: 10px 0 14px 0;
}

.flow-progress-meta{
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:12px;
  margin-bottom:8px;
  font-size:12px;
  font-weight:700;
  opacity:0.9;
}

.flow-progress-left,
.flow-progress-right{
  white-space:nowrap;
}

.flow-progress-track{
  height:10px;
  border-radius:999px;
  background: rgba(255,255,255,0.10);
  overflow:hidden;
}

.flow-progress-fill{
  height:100%;
  border-radius:999px;
}

  .section-title{
    text-align:center;
    margin:6px 0 8px;
  }
  .section-subtitle{
    text-align:center !important;
    max-width:780px;
    margin:0 auto 16px;
  }

  .home-section-intro{text-align:center;align-items:center;gap:10px}
  .home-section-intro .section-title{margin-bottom:0}
  .home-intro{margin-bottom:12px}
  .home-intro + .section-title{margin-top:0}
  .homepage-copy,
  .hero .homepage-copy{font-size:1rem}

  .hero.page-intro{
    align-items:center;
    text-align:center;
    gap:14px;
    padding:clamp(28px,5vw,66px) clamp(10px,3vw,35px) clamp(16.5px,2.7vw,31.5px);
    margin-bottom:13.5px;
  }
  .page-intro .homepage-copy{max-width:56ch;line-height:1.65;text-wrap:balance}
  @media(max-width:480px){
    .hero.page-intro{gap:11px;padding-top:25px;padding-bottom:13.5px;margin-bottom:9.75px}
  }

  .payment-note{
    max-width:780px;
    margin:18px auto 0;
    color:var(--text);
    font-size:.875rem;
    line-height:1.5;
    text-align:center;
    text-wrap:balance;
  }
  .payment-note-lock{
    position:relative;
    display:inline-block;
    width:16px;
    height:13px;
    margin-inline-end:6px;
    vertical-align:-2px;
    border:2px solid #00796f;
    border-radius:3px;
  }
  .payment-note-lock::before{
    content:"";
    position:absolute;
    width:9px;
    height:8px;
    left:50%;
    top:-8px;
    transform:translateX(-50%);
    border:2px solid #00796f;
    border-bottom:0;
    border-radius:6px 6px 0 0;
  }

  .campaign-gallery-page{container-type:inline-size}
  .tiles-grid{
    display:grid;
    grid-template-columns:repeat(2,minmax(0,153px));
    justify-content:center;
    column-gap:14px;
    margin-top:14px;
  }

  @media(min-width:641px){
    @container (min-width:574px){
      .tiles-grid{grid-template-columns:repeat(4,minmax(0,153px))}
      .tiles-grid > .cause-tile:last-child:nth-child(2n + 1){grid-column:2 / span 2}
    }
    @container (min-width:868px){
      .tiles-grid{grid-template-columns:repeat(6,minmax(0,153px))}
      .tiles-grid > .cause-tile:last-child:nth-child(2n + 1){grid-column:auto / span 2}
      .tiles-grid > .cause-tile:last-child:nth-child(3n + 1){grid-column:3 / span 2}
      .tiles-grid > .cause-tile:nth-child(3n + 1):nth-last-child(2){grid-column:2 / span 2}
    }
  }

  .cause-tile{
    position:relative;
    display:grid;
    grid-template-columns:42px minmax(0,1fr);
    grid-template-rows:subgrid;
    grid-column:span 2;
    grid-row:span 7;
    column-gap:10px;
    min-width:0;
    padding:16px;
    margin-bottom:14px;
    background:linear-gradient(180deg,#ffffff,#f8feff);
    border:1px solid var(--border);
    border-radius:18px;
    box-shadow:0 10px 24px rgba(3,46,66,.10);
  }
  .cause-tile::before{
    content:"";
    grid-area:1 / 1 / -1 / -1;
    align-self:start;
    width:100%;
    aspect-ratio:320 / 380;
    pointer-events:none;
  }
  .cause-img{
    grid-area:1 / 1 / 3 / 2;
    align-self:center;
    width:42px;height:42px;
    border-radius:14px;
    border:1px solid var(--border);
    background:var(--bg-soft);
    display:flex;align-items:center;justify-content:center;
    overflow:hidden;
  }
  .cause-img img{width:100%;height:100%;object-fit:cover;display:block}
  .cause-name,.cause-prizes{grid-column:2;overflow-wrap:anywhere}
  .cause-name{grid-row:1;align-self:end;font-weight:900;font-size:15px;line-height:1.2}
  .cause-prizes{grid-row:2;align-self:start;font-size:13px;line-height:1.3;padding-top:3px}
  .cause-poster,.cause-about,.tile-progress,.tile-cta{grid-column:1 / -1;min-width:0}
  .cause-poster{grid-row:3;margin-top:12px;border-radius:12px;overflow:hidden}
  .cause-poster img{width:100%;height:110px;object-fit:contain;display:block;background:#fff}
  .cause-about{grid-row:4 / 6;margin-top:10px;color:var(--muted);font-size:13px;line-height:1.45}
  .tile-progress{grid-row:6;margin-top:12px}
  .tile-progress .muted{font-size:12px;margin-bottom:6px}
  .cause-tile .tile-cta{grid-row:7;margin-top:12px}
  .cause-tile .tile-cta .btn{width:100%;text-align:center;white-space:normal}
  .cause-tile .tile-cta .btn:disabled{
    opacity:1;
    background:linear-gradient(135deg,var(--brand),var(--brand-2));
    color:#fff;
    cursor:default;
    transform:none;
    box-shadow:none;
  }

  .progress-track{
    height:8px;
    border-radius:999px;
    background:rgba(207,227,234,0.75);
    overflow:hidden;
    border:1px solid rgba(207,227,234,0.9);
  }
  .progress-fill{
    height:100%;
    width:0%;
    background:linear-gradient(90deg, var(--brand), var(--brand-2));
  }

/* Keep answer pills horizontally aligned (works for both initial render + JS re-render) */
#optionsWrap .skill-option{
  display:flex;
  align-items:center;
  gap:10px;
  cursor:pointer;
}

/* --- Tick rows: perfect circle + aligned text --- */

/* Try to catch your tick wrapper regardless of exact class name */
.ticks,
.ticks-block,
.tick-list{
  text-align:left;
}

/* Each tick line becomes a clean flex row */
.tick,
.tick-line,
.ticks .row,
.ticks-block .row{
  display:flex;
  align-items:flex-start;
  gap:10px;
}

/* The circular ✓ badge (cover common class names) */
.tick-badge,
.tick-dot,
.tick-icon,
.tick-circle,
.ticks .badge,
.ticks-block .badge{
  width:22px;
  height:22px;
  min-width:22px;
  min-height:22px;
  border-radius:50% !important;     /* force perfect circle */
  display:inline-flex;
  align-items:center;
  justify-content:center;
  line-height:1;                   /* stop vertical wobble */
  flex:0 0 22px;                    /* never stretch */
}

/* If your ✓ is an SVG or pseudo element inside, keep it centered */
.tick-badge svg,
.tick-icon svg,
.tick-circle svg{
  width:14px;
  height:14px;
}

  .tile-cta{
    margin-top:12px;
  }
  .tile-cta .btn{
    width:100%;
    justify-content:center;
  }
  .btn[disabled]{
    opacity:0.55;
    cursor:not-allowed;
  }

  .campaign-hero-actions{
    display:flex;
    flex-wrap:wrap;
    justify-content:flex-end;
    align-items:center;
    gap:6px;
  }

  .campaign-hero-actions .campaign-help-link{
    padding:6px 10px;
    font-size:12px;
  }

  .fixed-ticket-price,
  .hero .fixed-ticket-price{
    color:#0c615a;
    font-size:13px;
    font-weight:600;
    line-height:1.35;
    text-align:center;
    overflow-wrap:anywhere;
  }
  .fixed-ticket-price strong{font-weight:800}
  .tile-cta .fixed-ticket-price{margin:0 0 6px}
  .hero .fixed-ticket-price--hero{
    margin:8px auto 0;
    font-size:clamp(16px,2.5vw,20px);
  }
  .hero .fixed-ticket-price--entry{margin:14px 0 0}
  @media(max-width:640px){
    .tile-cta .fixed-ticket-price{font-size:11px}
  }

@media (max-width:600px){
  .nav{
    padding:6px 12px;
    border-radius:0;
  }
}

/* =========================
   NAVBAR LOGO – PRO VERSION
   ========================= */

.logo{
  display:flex;
  align-items:center;
  gap:4px;
  text-decoration:none;
  color:var(--text);
}

.logo-badge-img{
  height:90px;              /* was 100px (also helps banner thickness) */
  width:auto;
  max-width:110px;          /* allow it to occupy a wider box */
  flex-shrink:0;
  display:block;
  object-fit:contain;
}

/* Keep text visually lighter */
.logo strong{
  display:flex;
  align-items:center;
  font-size:20px;
  font-weight:800;
  letter-spacing:0.04em;
  line-height:1;
  white-space:nowrap;
}

@media (max-width:420px){
  .logo-badge-img{
    height:56px;
    max-width:64px; 
  }

  .logo strong{
    font-size:16px;
    letter-spacing:0.04em;
  }
}

.logo strong{
  padding-top:0px;
}

  .nav-links,.nav-actions{
    display:flex;
    align-items:center;
  }

  .nav-links{gap:4px}
  .nav-actions{justify-content:flex-end}

  .nav-links a,.nav .nav-partner,.nav-links .campaign-picker-trigger{
    color:var(--muted);
    padding:10px 16px;
    border-radius:999px;
    border:1px solid transparent;
    font-size:15px;
    white-space:nowrap;
  }

  @media (max-width:420px){
    .nav{flex-wrap:wrap;column-gap:6px}
  }

  .nav-links a:hover,.nav-partner:hover,.nav-links .campaign-picker-trigger:hover{
    border-color:var(--border);
    color:var(--text);
    background:rgba(0,184,169,0.06);
  }

  .card{
    margin-top:10px;

    background:#ffffff;

    border:1px solid var(--border);
    border-radius:var(--radius);
    padding:24px 20px 22px;
    box-shadow:var(--shadow);
  }

  /* Secondary (inner) card – very light grey */
  .card.secondary{
    background:var(--card-2);
    box-shadow:none;
    padding:16px 16px;
    border-radius:14px;
  }

  .hero{
    display:flex;
    flex-direction:column;
    gap:10px;
  }

  .hero h1{
    margin:0;
    font-size:26px;
    letter-spacing:0.01em;
  }

  h1.page-title{
    margin:0;
    font-family:inherit;
    font-size:clamp(1.9rem,5.6vw,4rem);
    font-weight:700;
    line-height:1.08;
    letter-spacing:-.055em;
    text-align:center;
    text-wrap:balance;
  }
  .page-title span{color:var(--brand)}
  @media(max-width:600px){
    h1.page-title{font-size:min(2.1rem,calc(8vw - 6px))}
    .home-intro-featured .page-title{white-space:nowrap}
  }

  .hero p{
    margin:0;
    color:var(--muted);
    font-size:14px;
  }

  h2{
    font-size:20px;
    margin-bottom:6px;
  }

  .stack{
    display:flex;
    flex-wrap:wrap;
    gap:8px;
  }

  .row{
    display:flex;
    flex-wrap:wrap;
    gap:10px;
    align-items:center;
  }

  .pill,
  .btn{
    display:inline-flex;
    align-items:center;
    justify-content:center;
    gap:8px;
    padding:11px 14px;
    border-radius:999px;
    border:1px solid var(--border);
    color:var(--text);
    background:#ffffff;
    cursor:pointer;
    font-size:13px;
    line-height:1.1;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      box-shadow var(--transition-fast),
      transform var(--transition-fast),
      color var(--transition-fast),
      opacity var(--transition-fast);
  }

  .pill:hover{
    background:#f3fafc;
    border-color:#9ad7e0;
    transform:translateY(-1px);
    box-shadow:0 10px 24px rgba(3,46,66,0.16);
  }

  .btn{
    background:linear-gradient(135deg,var(--brand),var(--brand-2));
    border:none;
    color:#ffffff;
    font-weight:700;
    padding-inline:16px;
    text-decoration:none; /* important for <a class="btn"> */
  }

  .btn.toolbar-logout{padding:11px 14px;border:1px solid transparent}

  /* Small button variant for admin/partner toolbars */
  .btn.small{
    padding:9px 12px;
    font-size:12px;
  }

  /* Large primary button (used on charity page CTA) */
  .btn.big{
    padding:14px 16px;
    font-size:15px;
  }

  /* Red danger button (Delete) */
  .btn.danger{
    background:var(--danger);
    border:none;
    color:#ffffff;
    font-weight:800;
    text-decoration:none;
  }
  .btn.danger:hover{
    filter:brightness(0.95);
  }

  .btn:hover{
    box-shadow:0 10px 24px rgba(0,184,169,0.35);
    transform:translateY(-1px);
  }

  .btn.secondary{
    background:transparent;
    border:1px solid var(--border);
    color:var(--brand);
  }

  button[disabled],
  button:disabled{
    opacity:0.7;
    cursor:default;
    box-shadow:none;
    transform:none;
  }

  /* Discreet secondary action (Continue without donating) */
  .btn-discreet {
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 999px;
    background: transparent;
    border: 1px solid rgba(0, 128, 128, 0.35);
    color: rgba(0, 90, 90, 0.85);
    opacity: 0.75;
  }

  .btn-discreet:hover {
    opacity: 1;
    background: rgba(0, 128, 128, 0.04);
  }

  form{
    display:flex;
    flex-direction:column;
    gap:8px;
    margin-top:10px;
  }

  label{
    font-size:13px;
    color:var(--muted);
    display:flex;
    flex-direction:column;
    gap:4px;
  }

  input,select,textarea{
    font:inherit;
    padding:11px 14px;
    border-radius:12px;
    border:1px solid var(--border);
    background:#f8fafc;   /* lighter neutral grey */
    color:var(--text);
    outline:none;
    transition:border-color var(--transition-fast), box-shadow var(--transition-fast), background var(--transition-fast);
  }

  textarea{
    border-radius:var(--radius-sm);
    min-height:80px;
    resize:vertical;
  }

  input:focus,select:focus,textarea:focus{
    border-color:var(--brand);
    box-shadow:0 0 0 1px rgba(0,184,169,0.25);
    background:#ffffff;
  }

  /* Discrete text-style action (e.g., "Continue without donating") */
  .btn.link{
    background:transparent;
    border:none;
    color:var(--brand);
    padding:4px 0;
    font-weight:700;
    box-shadow:none;
  }
  .btn.link:hover{
    text-decoration:underline;
    box-shadow:none;
    transform:none;
  }

  /* Outline pill buttons (used on final confirmation page) */
  .btn.outline{
    background: transparent;
    border: 1.5px solid var(--brand);
    color: var(--brand);
    box-shadow: none;
  }

  .btn.outline:hover{
    background: rgba(0,184,169,0.08);
    box-shadow: none;
  }

  .muted{color:var(--muted);}
  .sep{height:10px;}

  table{
    width:100%;
    border-collapse:collapse;
    margin-top:14px;
    border-radius:var(--radius-sm);
    overflow:hidden;
    font-size:13px;
    background:#ffffff;
    border:1px solid var(--border);
  }

  thead th{
    background:#e8f5f7;
    color:var(--muted);
    font-weight:600;
  }

  th,td{
    padding:9px 10px;
    border-bottom:1px solid #e0edf2;
    text-align:left;
    vertical-align:top;
  }

  tbody tr:nth-child(even) td{
    background:#f7fcfd;
  }

  tbody tr:hover td{
    background:#eaf7f8;
  }

  .badge{
    display:inline-flex;
    align-items:center;
    padding:4px 9px;
    border-radius:12px;
    border:1px solid #9ad7e0;
    color:#0f3f4a;
    font-size:12px;
    background:#e5f6f7;
  }

  .badge.ok{
    background:rgba(30,169,122,0.08);
    border-color:#1ea97a;
    color:#0c6a4c;
  }

  .badge.warn{
    background:rgba(245,166,35,0.08);
    border-color:#f5a623;
    color:#8a5c12;
  }

  .badge.danger{
    background:rgba(233,79,55,0.08);
    border-color:#e94f37;
    color:#7b2315;
  }

  .progress{
    height:10px;
    background:#e4f2f6;
    border:1px solid #cfe3ea;
    border-radius:999px;
    overflow:hidden;
    box-shadow:inset 0 0 6px rgba(3,46,66,0.12);
  }

  .progress > i{
    display:block;
    height:100%;
    background:linear-gradient(90deg,var(--brand),var(--brand-2));
    box-shadow:0 0 14px rgba(0,184,169,0.45);
    transition:width 220ms ease-out;
  }

  .steps-grid{
    margin-top:18px;
    display:grid;
    gap:14px;
    grid-template-columns:repeat(2,minmax(0,1fr));
  }

  @media (min-width:1040px){
    .steps-grid{grid-template-columns:repeat(3,minmax(0,1fr))}
  }

 .step-card{
   background:var(--card);
   border-radius:var(--radius);
   padding:14px 14px 16px;
   border:1px solid rgba(207,227,234,0.8);
   box-shadow:0 10px 30px rgba(3,46,66,0.08);
   display:flex;
   flex-direction:column;
   gap:8px;
   text-align:left;
 }

 .step-header{
   display:flex;
   align-items:center;
   gap:8px;
   justify-content:flex-start;
 }

 .step-icon{
   width:32px;
   height:32px;
   border-radius:999px;
   display:grid;
   place-items:center;
   background:var(--bg-soft);
   color:var(--brand);
   font-size:18px;
   flex-shrink:0;
 }

 .step-label{
   font-size:11px;
   text-transform:uppercase;
   letter-spacing:0.06em;
   color:var(--muted);
 }

 .step-title{
   font-size:15px;
   font-weight:600;
   color:var(--text);
 }

 .step-body{
   font-size:13px;
   color:var(--muted);
   line-height:1.5;
   text-align:left;
 }

 @media (max-width:640px){
   .steps-grid{grid-template-columns:minmax(0,1fr);gap:12px}
 }

 .step-header strong,
 .step-header .step-title,
 .step-header div{
   text-align:left;
 }

 .countdown-card{
   border:1px solid rgba(207,227,234,0.9);
   background: var(--card-2);
   display:flex;
   align-items:center;
   justify-content:space-between;
   gap:10px;
   flex-wrap:wrap;

   border-radius:999px;
   padding:12px 16px;
 }

 /* Countdown banner — full-width square strip at all sizes (like Tickets Claimed) */
 .countdown-card{
   margin-left:-18px;
   margin-right:-18px;

   border-left:0;
   border-right:0;

   border-radius:0;              /* square edges */
   padding:14px 18px;            /* align with card padding */
 }


  /* Make raffle countdown banner full-width inside the card (like Tickets Claimed) */
   .layout-narrow .countdown-card{
     margin-left:-18px;
     margin-right:-18px;

     border-left:0;
     border-right:0;

     border-radius:0;                 /* straight edges like Tickets Claimed */
     padding:14px 18px;               /* match the card side padding */
   }

  .layout-narrow .countdown-card{
    margin-top:10px;
    margin-bottom:10px;
    border-top:1px solid rgba(207,227,234,0.9);
    border-bottom:1px solid rgba(207,227,234,0.9);
  }

  .countdown-label{
    font-size:13px;
    color:var(--text-soft);
    text-align:left;
  }

  .countdown-label .step-label{
    margin-bottom:2px;
  }

  .countdown-timer{
    display:flex;
    gap:8px;
  }

  .cd-part{
    min-width:58px;
    padding:9px 10px;
    border-radius:14px;
    background:#ffffff;
    text-align:center;
    box-shadow:0 4px 12px rgba(3,46,66,0.08);
  }

  .cd-value{
    font-weight:600;
    font-size:15px;
    color:var(--text);
  }

  .cd-caption{
    font-size:11px;
    color:var(--muted);
  }

  @media (max-width:600px){
    .countdown-card{
      align-items:flex-start;
    }
    .countdown-timer{
      width:100%;
      justify-content:flex-start;
      flex-wrap:wrap;
    }
  }

  .footer{
    color:var(--muted);
    text-align:center;
    margin-top:16px;
    font-size:12px;
    opacity:0.85;
  }

  .banner{
    padding:14px 16px;
    border-radius:16px;
    text-align:center;
    font-weight:800;
    letter-spacing:.08em;
    text-transform:uppercase;
    margin: 12px auto 18px;
    max-width: 720px;
 }
 .banner-comingsoon{ background: rgba(0,0,0,.08); }

 .form-disabled{
   opacity:.55;
   filter: grayscale(0.15);
 }
 .form-disabled input,
 .form-disabled button{
   pointer-events:none;
 }

  .step-kicker { font-size:12px; letter-spacing:.08em; text-transform:uppercase; opacity:.75; margin-bottom:6px; }

  .big-number { font-size:58px; font-weight:800; letter-spacing:.02em; }

    .hold-ok{
    display:flex;
    gap:10px;
    justify-content:center;
    align-items:flex-start;

    /* IMPORTANT: make it a “layout wrapper”, not a separate box */
    padding:0;
    background: transparent;
    border: 0;
    box-shadow: none;

    /* keep the nice fade-in motion */
    opacity: 0;
    transform: translateY(6px);
    animation: holdFadeIn 420ms ease-out forwards;

    max-width:none;
    margin:0;
  }

  .tick{
    width:26px;
    height:26px;
    border-radius:999px;
    display:inline-flex;
    align-items:center;
    justify-content:center;
    font-weight:900;
    background: rgba(0,184,169,0.04);
    border: 1px solid rgba(0,184,169,0.08);
    color: var(--ok);
  }

  /* Nicer wheel with pointer */
  .wheel-wrap{
    position:relative;
    width:220px; height:220px;
    margin:0 auto;
  }
  
.wheel{
  position:absolute;
  inset:0;
  border-radius:999px;

  /* Premium outer ring */
  border:10px solid rgba(0,184,169,.18);

  /* Depth without harsh contrast */
  box-shadow:
    0 18px 40px rgba(3,46,66,.12),
    inset 0 0 0 1px rgba(255,255,255,.35);

  /* Subtle casino-style surface (no harsh slices) */
  background:
    /* soft highlight */
    radial-gradient(circle at 30% 25%, rgba(255,255,255,.35), transparent 55%),

    /* inner depth ring */
    radial-gradient(circle at center,
      transparent 60%,
      rgba(18,49,61,.10) 61% 70%,
      transparent 71%
    ),

    /* very subtle segmented feel */
    repeating-conic-gradient(
      from -90deg,
      rgba(0,184,169,.18) 0 12deg,
      rgba(39,198,214,.10) 12deg 24deg
    );

  overflow:hidden;
  transform: rotate(0deg);
}

.wheel::before{
  content:"";
  position:absolute;
  inset:12px;
  border-radius:999px;
  background:
    repeating-conic-gradient(
      from -90deg,
      rgba(255,255,255,.18) 0 1deg,
      transparent 1deg 12deg
    );
  opacity:.22;
  pointer-events:none;
}

.wheel::after{
  content:"";
  position:absolute;
  inset:0;
  border-radius:999px;
  background:
    radial-gradient(circle at 50% 30%, rgba(255,255,255,.22), transparent 55%),
    radial-gradient(circle at 50% 65%, rgba(18,49,61,.08), transparent 65%);
  pointer-events:none;
}

.wheel-center{
  position:absolute;
  width:72px;
  height:72px;
  left:50%;
  top:50%;
  transform: translate(-50%,-50%);
  border-radius:999px;

  background:
    radial-gradient(circle at 30% 30%, #ffffff, #f2f6f8);

  border:7px solid rgba(0,184,169,.22);

  box-shadow:
    0 4px 10px rgba(3,46,66,.18),
    inset 0 0 0 2px rgba(255,255,255,.6);
}

.wheel-pointer{
  position:absolute;
  left:50%;
  top:-4px;
  transform: translateX(-50%);
  width:0;
  height:0;

  border-left:14px solid transparent;
  border-right:14px solid transparent;
  border-bottom:26px solid rgba(0,184,169,.55);

  filter: drop-shadow(0 6px 10px rgba(3,46,66,.18));
  z-index:5;
}


  /* quick spin while waiting for API */
  /* Casino-style spin (with wobble) */
  .wheel.wheel-spinning{
    animation:
      wheelSpinFast .6s linear infinite,
      wheelWobble .9s ease-in-out infinite;
    will-change: transform;
  }

  @keyframes wheelSpinFast {
    to { transform: rotate(360deg); }
  }

  @keyframes holdFadeIn {
    from {
      opacity: 0;
      transform: translateY(6px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  /* Tighter button spacing on mobile (confirmation page) */
  @media (max-width: 480px) {
    .row{
      gap:6px !important;
    }
    .wheel-wrap{
      width:190px;
      height:190px;
    }
    .wheel{
      border-width:9px;
    }
    .wheel-center{
      width:64px;
      height:64px;
      border-width:7px;
    }
  }

  @keyframes wheelWobble {
    0%   { filter: brightness(1); }
    50%  { filter: brightness(1.05); }
    100% { filter: brightness(1); }
  }

  /* =========================
     Legal pages (Terms/Privacy)
     ========================= */
  .card.page-legal{
    padding:24px clamp(20px, 5vw, 42px) clamp(20px, 5vw, 42px);
    text-align:left;
    line-height:1.65;
  }


  .page-legal .legal-content{
    display:grid;
    gap:16px;
    min-width:0;
    font-size:1rem;
    overflow-wrap:anywhere;
  }

  .page-legal .legal-content p{margin:0}
  .page-legal .legal-content h2{
    margin:0;
    color:var(--text);
    font-size:1.35rem;
    line-height:1.3;
  }

  .page-legal .legal-content h3{
    margin:0 0 4px;
    color:var(--text);
    font-size:1.05rem;
    line-height:1.4;
  }

  .page-legal .legal-content strong{font-weight:700}
  .page-legal .legal-contact{margin-top:22px;padding-top:18px;border-top:1px solid var(--border)}
  .page-legal a[href^="mailto:"]{text-decoration:underline;text-underline-offset:3px}

  .page-legal .legal-divider{
    width:100%;
    height:1px;
    border:0;
    background:var(--border);
    margin:20px 0;
  }

  .page-legal .page-intro + .legal-divider{margin-top:0}
  .page-legal .legal-content .legal-divider{margin:8px 0 0}

  /* Legal breadcrumb row */
  .legal-breadcrumb{
    display:flex;
    align-items:center;
    gap:8px;
    font-size:12px;
    color:var(--muted);
    margin-top:10px;
  }

  .legal-breadcrumb a{
    color:var(--muted);
    text-decoration:none;
    border-bottom:1px solid transparent;
  }

  .legal-breadcrumb a:hover{
    color:var(--text);
    border-bottom-color:rgba(0,184,169,0.35);
  }

  .legal-breadcrumb .sep{
    opacity:0.6;
  }

  .nav{min-height:60px}
  .nav-menu{position:relative}
  @media(min-width:881px){
    .nav{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr)}
    .nav .logo{justify-self:start}
  }
  @media(min-width:881px) and (max-width:1140px){
    .nav{padding-inline:8px}
    .nav .nav-links{gap:1px}
    .nav .nav-links a,.nav .nav-partner,.nav .nav-links .campaign-picker-trigger{padding-inline:6px;font-size:13px}
  }
  .nav-menu summary{display:grid;place-items:center;list-style:none;cursor:pointer;width:44px;height:44px}
  .nav-menu-icon{display:grid;gap:4px;width:20px;transition:transform var(--transition-fast)}
  .nav-menu-icon span{height:2px;background:currentColor;border-radius:2px}
  .nav-menu[open] .nav-menu-icon{transform:rotate(-90deg)}
  @media (prefers-reduced-motion:reduce){
    .nav-menu-icon{transition:none}
  }
  .nav-menu summary::-webkit-details-marker{display:none}
  .nav-menu > div{
    position:absolute;z-index:50;top:calc(100% + 4px);right:0;min-width:165px;
    max-height:calc(100dvh - 72px);overflow-y:auto;background:#fff;border:1px solid var(--border);
    border-radius:12px;padding:6px;box-shadow:var(--shadow);
  }
  .campaign-picker-trigger{background:none;font:inherit;cursor:pointer}
  .campaign-picker-trigger:focus-visible,.campaign-picker-close:focus-visible{
    outline:2px solid #087a73;outline-offset:3px
  }
  .nav-menu > div a,.nav-menu .campaign-picker-trigger{
    display:block;padding:9px 10px;color:var(--text);border-radius:8px
  }
  .nav-menu .campaign-picker-trigger{width:100%;border:0;text-align:left}
  .nav .nav-partner.pill,
  .nav-menu > div .nav-menu-partner{
    color:var(--text);
    border-color:var(--border);
    border-radius:999px;
  }
  .nav-menu > div .nav-menu-partner{display:inline-flex;margin:4px 0 2px;font-size:inherit;line-height:inherit}
  .nav-menu > div :is(a,.campaign-picker-trigger):hover,
  .nav-menu > div :is(a,.campaign-picker-trigger):focus-visible{background:var(--bg-soft)}
  .campaign-picker{
    width:min(580px,calc(100% - 32px));max-height:calc(100dvh - 32px);margin:auto;
    padding:22px;color:var(--text);background:var(--card);
    border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow)
  }
  .campaign-picker::backdrop{background:rgba(18,49,61,.5)}
  .campaign-picker-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
  .campaign-picker-heading h2{margin:0}
  .campaign-picker-close{
    background:var(--bg-soft);color:var(--text);font:inherit;border:1px solid var(--border);
    border-radius:999px;padding:5px 11px;cursor:pointer
  }
  .campaign-picker-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,174px),1fr));gap:10px}
  .campaign-picker-card{
    display:flex;align-items:center;gap:10px;min-width:0;padding:10px;
    color:var(--text);background:var(--card-2);border:1px solid var(--border);border-radius:12px;
    font-weight:700;overflow-wrap:anywhere
  }
  .campaign-picker-card:hover{background:var(--bg-soft);color:var(--text)}
  .campaign-picker-card img,.campaign-picker-mark{
    width:40px;height:40px;flex:none;object-fit:contain;border-radius:8px;background:var(--bg-soft)
  }
  .campaign-picker-mark{display:grid;place-items:center;color:#087a73}
  .campaign-picker-status:not(:empty){margin:4px 0 10px}
  a[href^="mailto:"]{overflow-wrap:anywhere}
  .footer .footer-copyright{color:inherit;font:inherit}
  .footer .footer-email{color:var(--brand);font:inherit}
  @media(max-width:880px){
    .nav{min-height:48px}
    .nav .nav-links,.nav .nav-partner{display:none}
    .nav-menu{position:static}
    .nav-menu > div{width:47%;min-width:0;right:24px}
  }
  @media(max-width:600px){
    .nav-menu > div{right:12px}
  }
  .wordmark,.nav .wordmark{
    color:var(--text);font-size:20px;font-weight:900;letter-spacing:-.45px;line-height:1;white-space:nowrap
  }
  .wordmark span{color:var(--brand)}
  .archive-heading{text-align:center;margin-bottom:12px}
  .hero.archive-heading{align-items:center}
  .faq-list{display:grid;gap:28px;max-width:800px;margin:0 auto}
  .faq-section{display:grid;gap:10px}
  .faq-section h2{margin:0 0 2px}
  .faq-item{border:1px solid var(--border);border-radius:12px;background:var(--card)}
  .faq-item summary{
    display:flex;justify-content:space-between;align-items:center;gap:12px;
    padding:14px 16px;border-radius:12px;list-style:none;cursor:pointer;font-weight:700
  }
  .faq-item summary::-webkit-details-marker{display:none}
  .faq-item summary:hover,.faq-item[open] summary{background:var(--bg-soft)}
  .faq-item summary:focus-visible{outline:2px solid #087a73;outline-offset:2px}
  .faq-chevron{
    flex:0 0 9px;height:9px;border:solid #087a73;border-width:0 2px 2px 0;
    transform:rotate(45deg);margin:0 4px 4px
  }
  .faq-item[open] .faq-chevron{transform:rotate(225deg);margin-bottom:0}
  .faq-answer{padding:14px 16px 16px;line-height:1.6}
  .faq-answer p + p{margin-top:10px}
  .faq-answer a{color:var(--brand);text-decoration:underline;text-underline-offset:3px}
  .home-section-intro .archive-action{margin-top:2px;padding:7px 12px;font-size:1rem;text-decoration:none}
  #past-tiles{margin-top:18px}
  .tiles-grid > .muted{grid-column:1 / -1}
  @media(max-width:640px){
    .campaign-gallery-page,.page-legal{margin-inline:-8px}
    .campaign-gallery-page{padding-inline:10px}
    .tiles-grid{grid-template-columns:repeat(4,minmax(0,1fr));column-gap:8px}
    .tiles-grid > .cause-tile:last-child:nth-child(2n + 1){grid-column:2 / span 2}
    .cause-tile{
      grid-template-columns:28px minmax(0,1fr);
      column-gap:5px;
      padding:8px;
      margin-bottom:8px;
      border-radius:10px;
    }
    .cause-img{width:28px;height:28px;border-radius:7px}
    .cause-name{font-size:11px;line-height:1.14}
    .cause-prizes{font-size:10px;line-height:1.18}
    .cause-poster{margin-top:6px;border-radius:7px}
    .cause-poster img{height:52px}
    .cause-about{margin-top:5px;font-size:9px;line-height:1.3}
    .tile-progress,.cause-tile .tile-cta{margin-top:6px}
    .tile-progress .muted{font-size:9px;margin-bottom:3px}
    .tile-progress .progress-track{height:5px}
    .cause-tile .tile-cta .btn{padding:4px 3px;font-size:10px}
  }
  .cause-about{overflow-wrap:anywhere}
  .campaign-winner{color:#0c615a;overflow-wrap:anywhere}
  .hero .campaign-winner{margin:8px 0 0;font-size:15px}
  .cause-about ul,.cause-about ol{padding-left:1.3em}
  .cause-about p + p,.campaign-description p + p{margin-top:.65em}
  .campaign-soldout-status{display:flex;justify-content:center;margin:6px 0 2px}
  .campaign-soldout-status .campaign-status-chip{
    padding:9px 26px;
    border:1px solid #c6e8e6;
    border-radius:999px;
    background:var(--bg-soft);
    color:#0c615a;
    font-size:clamp(20px,4vw,28px);
    font-weight:900;
    line-height:1.2;
  }
  .archive-contact{border-top:1px solid var(--border);margin-top:24px;padding-top:20px}
  .archive-heading a:not(.btn){color:var(--brand);font-weight:650;text-decoration:underline;text-underline-offset:3px}
  .admin-edit-header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:16px}
  .admin-edit-header p{margin-top:4px}
  .admin-edit-form{display:grid;gap:16px}
  .admin-edit-panel{min-width:0;padding:clamp(12px,3vw,20px);border:1px solid var(--border);border-radius:14px;background:var(--card-2)}
  .admin-edit-panel > h3:first-child{margin:0 0 12px;color:#0c615a}
  .admin-edit-columns{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
  .admin-edit-panel label{margin-top:10px}
  .admin-edit-panel input[type=file],.admin-edit-panel img{max-width:100%}
  .admin-edit-actions{position:sticky;bottom:0;z-index:4;display:flex;justify-content:flex-end;padding:10px 0;background:var(--card)}
  @media(max-width:680px){.admin-edit-columns{grid-template-columns:minmax(0,1fr)}}
  .campaign-description{max-width:720px;margin:12px auto 0;line-height:1.55;overflow-wrap:anywhere}
  .campaign-description ul,.campaign-description ol{padding-left:1.4em;text-align:left}
  .entry-summary{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;width:100%;max-width:440px;margin:14px auto;text-align:center}
  .entry-summary > div{padding:12px;border:1px solid var(--border);border-radius:12px;background:var(--bg-soft)}
  .entry-summary strong{display:block;font-size:1.25rem}
  .inventory-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(34px,1fr));gap:4px}
  .ticket-chip{text-align:center;padding:3px;border-radius:5px;font-weight:650;background:#dcf3e6;color:#146249}
  .ticket-taken{background:#f8e0e1;color:#8c2934;text-decoration:line-through}
  .countdown-card.campaign-terms{display:block;text-align:left;overflow-wrap:anywhere;background:var(--card);font-size:10pt;border-bottom:0;margin-bottom:0}
  .campaign-terms ul,.campaign-terms ol{padding-left:1.6em}
  .footer-contact{margin-top:6px}
  .contact-trap{position:absolute;left:-10000px}
  .contact-fields{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,2fr);gap:16px;align-items:start}
  .contact-details{display:grid;gap:10px;min-width:0}
  .contact-title{margin-bottom:12px}
  .campaign-identity{display:flex;align-items:center;justify-content:center;gap:12px;margin:0 0 16px;text-align:center}
  .campaign-identity-main{margin:6px 0 0}
  .campaign-identity img{width:52px;height:52px;flex:0 0 52px;border-radius:14px;border:1px solid var(--border);object-fit:cover}
  .campaign-identity .campaign-name{margin:0;font-size:clamp(20px,4vw,26px);font-weight:800;line-height:1.15;overflow-wrap:anywhere;min-width:0}
  .contact-fields label{display:grid;gap:4px;min-width:0}
  .contact-fields > label{align-self:stretch;grid-template-rows:auto 1fr}
  .contact-fields input,.contact-fields textarea{width:100%;box-sizing:border-box}
  .contact-fields textarea{height:100%;min-height:180px;resize:vertical}
  @media(max-width:600px){
    .contact-fields{grid-template-columns:minmax(0,1fr)}
    .contact-fields textarea{height:auto}
  }

  .entry-toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .entry-filter{display:flex;justify-content:flex-start;align-items:flex-end;flex-wrap:wrap;gap:10px;margin:10px 0 14px}
  .entry-filter label{max-width:260px;text-align:left}
  .entry-table-scroll{max-width:100%;overflow-x:auto}
  .entry-table-scroll:focus-visible{outline:2px solid var(--brand);outline-offset:2px;border-radius:var(--radius-sm)}
  .entry-table-hint{display:none}
  .entry-records-table th,.entry-records-table td{white-space:nowrap;vertical-align:middle}
  .entry-records-table .record-selection input{width:auto;accent-color:var(--brand)}
  .entry-records-table .record-actions{white-space:nowrap}
  @media(max-width:700px){
    .entry-import label,.entry-filter label{min-width:0;width:100%}
    .entry-import input[type="file"],.entry-filter select{width:100%;max-width:100%;min-width:0}
    .records-table:not(.entry-records-table){display:block;background:transparent;border:0;overflow:visible}
    .records-table:not(.entry-records-table) tbody{display:grid;gap:10px}
    .records-table:not(.entry-records-table) tbody tr{
      display:grid;
      gap:7px;
      padding:12px;
      border:1px solid var(--border);
      border-radius:var(--radius-sm);
      background:var(--card);
    }
    .records-table:not(.entry-records-table) tbody tr td{padding:0;border:0;background:transparent;overflow-wrap:anywhere}
    .records-table:not(.entry-records-table) td[data-label]{
      display:grid;
      grid-template-columns:minmax(65px, 30%) minmax(0, 1fr);
      gap:8px;
      align-items:baseline;
    }
    .records-table:not(.entry-records-table) td[data-label]::before{
      content:attr(data-label);
      color:var(--muted);
      font-weight:650;
    }
    .records-table:not(.entry-records-table) .record-actions{
      display:flex;
      flex-wrap:wrap;
      align-items:center;
      gap:6px;
      padding-top:8px;
      border-top:1px solid var(--border);
    }
    .records-table:not(.entry-records-table) .record-actions .pill,.records-table:not(.entry-records-table) .record-actions button{max-width:100%}
    .records-table:not(.entry-records-table) thead th:not(.record-selection){
      position:absolute;
      width:1px;
      height:1px;
      padding:0;
      border:0;
      clip-path:inset(50%);
      overflow:hidden;
      white-space:nowrap;
    }
    .records-table:not(.entry-records-table) thead .record-selection{padding:0 0 9px;background:transparent;border:0}
    .records-table:not(.entry-records-table) .record-selection label{display:flex;align-items:center;gap:8px}
    .records-table:not(.entry-records-table) .record-selection input{width:auto;accent-color:var(--brand)}
    .entry-table-hint{display:block;margin:6px 0 0;font-size:12px}
    .entry-records-table{font-size:13px;margin-top:6px}
    .entry-records-table th,.entry-records-table td{padding:4px 8px}
    .entry-records-table .record-actions .pill,.entry-records-table .record-actions button{min-height:32px;padding:5px 8px;font-size:12px}
  }
 
body .footer{width:100vw;margin-inline:calc((100% - 100vw)/2);margin-top:0;padding:0;text-align:left;background:#d7e9e8;color:#17363a}
.footer .shell{width:min(1200px,calc(100% - 56px));margin-inline:auto}
.footer .foot{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:20px;padding-block:35px}
.footer .foot>div{display:grid;align-content:start;justify-items:start;gap:8px}
.footer .foot .wordmark{font:900 24px/1 Arial,sans-serif;letter-spacing:-.055em;color:#17363a;text-decoration:none}
.footer .foot .wordmark span{color:#00b8a9}
.footer .foot a:not(.wordmark){font-size:.92rem}
.footer .foot :is(a,small),.footer .foot-tail a{color:#17363a}
.footer .foot-tail{display:grid;justify-content:center;justify-items:center;gap:6px;padding:12px 0 17px;border-top:1px solid #8aafb176;font-size:.72rem;line-height:1.4;text-align:center}
.footer .foot-tail .footer-copyright{white-space:nowrap}
.footer .foot-tail .footer-email{overflow-wrap:anywhere}
.footer .foot-tail .dmca-badge{padding:0;border:0;justify-self:center}
.footer .foot-tail .dmca-badge img{display:block;width:96px;height:auto;min-height:0}
@media(max-width:720px){.footer .shell{width:calc(100% - 36px)}.footer .foot{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.footer .foot>div:first-child{grid-column:1/-1}}
body{font-family:Arial,"Segoe UI",sans-serif;--text:#172829;--muted:#475755;--brand:#00b8a9;--border:#bfd1d1;--bg:#edf6f7;--bg-soft:#e7f2ef;--card:#fbfdfc;--card-2:#f4f6f2;--radius:6px;--radius-sm:5px;--shadow:0 8px 25px #12383a0d}
body .site-preview-header{position:sticky;top:0;z-index:15;background:#d7e9e8;border-bottom:1px solid #8aafb15c}
body .site-preview-header .nav{position:relative;inset:auto;display:grid;grid-template-columns:auto 1fr auto;gap:24px;align-items:center;width:min(1440px,calc(100% - 56px));min-height:72px;margin:0 auto;padding:0;background:transparent;color:#17363a;border:0;border-radius:0;box-shadow:none}
body .site-preview-header .nav-links{justify-content:center;gap:clamp(10px,2vw,28px)}
body .site-preview-header .nav :is(a,button){color:#17363a}
body .site-preview-header .nav :is(.nav-partner,.nav-menu summary){border:1px solid #28585c54;border-radius:6px;background:transparent;padding:8px 14px}
body .site-preview-header .nav-menu summary{width:40px;height:40px;padding:0;display:grid;place-items:center}
@media(max-width:900px){body .site-preview-header .nav{grid-template-columns:1fr auto;gap:10px;min-height:64px;width:calc(100% - 36px)}body .site-preview-header :is(.nav-links,.nav-partner){display:none}}
@media(max-width:720px){body .site-preview-header .nav{min-height:59px}body .site-preview-header .nav .wordmark{font-size:clamp(1.15rem,5.7vw,1.5rem)}body .site-preview-header .nav-menu summary{width:44px;height:44px}}
body .nav .wordmark{font:900 24px/1 Arial,sans-serif;letter-spacing:-.055em;color:#17363a}
body:has(.campaign-gallery-page),body:has(.page-intro),body.layout-narrow{background:#f4f6f2}
body .wrap .card{border-radius:5px;box-shadow:0 8px 25px #12383a0d}
body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap>.card{background:transparent;border:0;padding:0;box-shadow:none}
body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap{width:min(1200px,calc(100% - 56px));max-width:1200px;margin-inline:auto;padding:0}
body .card :is(.page-intro,.embedded-payment-heading,.campaign-identity){background:#e7f2ef;border-color:#bfd1d1}
body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap>.card :is(.page-intro,.hero:first-child){display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,.7fr);align-items:center;gap:24px;text-align:left!important;padding-block:clamp(36px,6vw,80px) clamp(22px,4vw,44px);background:#e7f2ef;box-shadow:0 0 0 100vmax #e7f2ef;clip-path:inset(0 -100vmax);border-bottom:1px solid #bfd1d1}
body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap>.card :is(.page-intro,.hero:first-child)>:only-child{grid-column:1/-1}
@media(max-width:720px){body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap{width:calc(100% - 36px)}body:is([data-screen=past_campaigns],[data-screen=terms],[data-screen=privacy],[data-screen=how_it_works],[data-screen=faqs],[data-screen=contact]) .wrap>.card :is(.page-intro,.hero:first-child){grid-template-columns:minmax(0,1fr);gap:10px;padding-block:26px 24px}body .card .page-title{font-size:clamp(2rem,8.4vw,3.6rem)}}
body .card .page-title{font:770 clamp(2rem,5.3vw,5rem)/.98 Arial,sans-serif;letter-spacing:-.065em}
body .card .page-title span{font:italic 500 1em/1 Georgia,serif;color:#006e61}
body.layout-narrow .card .hero h1{font-family:Arial,"Segoe UI",sans-serif;letter-spacing:-.065em;line-height:1.04}
body.layout-narrow .card .secondary{background:#fbfdfc;border-color:#bfd1d1}
body .received-ticket-number{display:inline-flex;justify-content:center;min-width:2.75em;padding:5px 11px;background:#b9ddd5;color:#103f39;border:1px solid #91b9b0;border-radius:4px}
body .campaign-picker{background:#f4f6f2}
body .public-ticket-layer{position:relative;isolation:isolate;overflow:visible}
body .public-ticket-layer>.scene{position:absolute;z-index:-1;top:0;left:50%;width:100vw;height:100%;transform:translateX(-50%);pointer-events:none}
body:has(.public-ticket-layer){overflow-x:clip}
body .faq-list{max-width:100%;grid-template-columns:repeat(2,minmax(0,1fr));align-items:start;gap:clamp(20px,4vw,56px)}
body .faq-section{border-top:3px solid #5d8f91;padding-block:16px;gap:0}
body .faq-section:nth-child(2n){border-color:#a3442c}
body .faq-item{border-inline:0;border-radius:0;background:transparent}
body .faq-item:last-child{border-bottom:1px solid #bfd1d1}
body .faq-item summary{padding:11px 0}
body .steps-grid{max-width:900px;grid-template-columns:minmax(0,1fr);gap:12px;margin-inline:0}
body .step-card{background:transparent;border:0;border-bottom:1px solid #bfd1d1;box-shadow:none}
body[data-screen=admin_charity_entries] .entry-summary>div{background:#c5dfdb;border:1px solid #a7c7c1;color:#153d3a}
body .entry-import-disclosure{margin-block:8px}body .entry-import-disclosure>summary{display:inline-flex;cursor:pointer}body .entry-import-disclosure>summary::-webkit-details-marker{display:none}
@media(max-width:720px){body .faq-list{grid-template-columns:minmax(0,1fr);gap:13px}body .entry-toolbar{column-gap:8px;row-gap:6px}body :is(.entry-toolbar,.entry-import,.entry-table-scroll) :is(button,.btn,.pill){padding:5px 7px;min-height:33px;font-size:clamp(.65rem,2.7vw,.73rem);line-height:1.15}body .entry-records-table{font-size:.76rem;line-height:1.35}body .entry-records-table :is(td,th){padding:6px 4px}body .entry-records-table :is(td,th):first-child{padding-inline:3px}body .entry-records-table td:is([data-label=Name],[data-label=Email]){white-space:normal;min-width:7em;max-width:11.5em;overflow-wrap:anywhere}}
</style>
   <script>
     document.addEventListener("click", event => {
       if (event.target instanceof Element && event.target.closest(".nav")
           && !event.target.closest(".nav a,.campaign-picker-trigger")) return;
       document.querySelectorAll(".nav .nav-menu[open]").forEach(menu => {
         menu.open = false;
       });
     }, true);
     document.addEventListener("click", async event => {
       if (!(event.target instanceof Element)) return;
       const dialog = document.getElementById("campaign-picker");
       if (event.target.closest(".campaign-picker-close") || event.target === dialog) {
         dialog.close();
         return;
       }
       const trigger = event.target.closest(".campaign-picker-trigger");
       if (!trigger || dialog.open) return;
       const menu = trigger.closest(".nav-menu");
       const focusTarget = menu ? menu.querySelector("summary") : trigger;
       const request = new AbortController();
       dialog.addEventListener("close", () => {
         request.abort();
         focusTarget.focus({preventScroll: true});
       }, {once: true});

       const status = dialog.querySelector(".campaign-picker-status");
       const cards = dialog.querySelector(".campaign-picker-cards");
       status.textContent = "Loading live campaigns…";
       cards.replaceChildren();
       dialog.showModal();
       try {
         const response = await fetch(dialog.dataset.url, {cache: "no-store", signal: request.signal});
         if (!response.ok) throw new Error("Unable to load campaigns");
         const campaigns = await response.json();
         if (!dialog.open || request.signal.aborted) return;
         for (const campaign of campaigns) {
           const card = document.createElement("a");
           card.className = "campaign-picker-card";
           card.href = campaign.url;
           const artwork = document.createElement(campaign.logo ? "img" : "span");
           if (campaign.logo) {
             artwork.src = campaign.logo;
             artwork.alt = "";
           } else {
             artwork.className = "campaign-picker-mark";
             artwork.setAttribute("aria-hidden", "true");
             artwork.textContent = "♥";
           }
           const name = document.createElement("span");
           name.textContent = campaign.name;
           card.append(artwork, name);
           cards.append(card);
         }
         status.textContent = campaigns.length ? "" : "There are no live campaigns at the moment";
       } catch {
         if (dialog.open && !request.signal.aborted) {
           status.textContent = "Live campaigns couldn’t load. Close this window and try again.";
         }
       }
     });
     document.addEventListener("submit", function(event) {
       const form = event.target;
       if (event.defaultPrevented || form.target === "_blank" || form.method !== "post") return;
       if (form.dataset.submitting === "1") {
         event.preventDefault();
         return;
       }
       // Keep the submitter enabled so the browser sends its value and honours formaction.
       form.dataset.submitting = "1";
       form.setAttribute("aria-busy", "true");
     });
     window.addEventListener("pageshow", () => {
       document.querySelectorAll("form[data-submitting]").forEach(form => {
         delete form.dataset.submitting;
         form.removeAttribute("aria-busy");
       });
     });
   </script>

   {% if stripe_checkout_preconnect %}
     <link rel="preconnect" href="https://checkout.stripe.com">
   {% endif %}
   {% raw %}<style>


:root{--ink:#102e2b;--muted:#50675f;--teal:#00b8a9;--deep:#00685d;--line:#ccdcd4;--paper:#f8faf5;--white:#fff;--mint:#dcefe8;--lime:#def59b;--dark:#102f2a;--serif:Georgia,'Times New Roman',serif;--sans:'Segoe UI',system-ui,sans-serif}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:96px}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.62 var(--sans)}h1,h2,h3,p,ul,ol{margin:0}h1,h2,h3{line-height:1.08}h1,h2{font-family:var(--serif);font-weight:500;letter-spacing:-.055em}h1{font-size:clamp(2.8rem,7vw,6.5rem)}h2{font-size:clamp(2rem,4vw,3.65rem)}h3{font-size:1.17rem}a{color:var(--deep);text-underline-offset:4px}a:hover{text-decoration-thickness:2px}button,input,textarea,select{font:inherit}button{cursor:pointer}button:disabled{cursor:default;opacity:.55}:focus-visible{outline:3px solid var(--deep);outline-offset:4px}img{max-width:100%}.shell{width:min(1240px,calc(100% - clamp(32px,10vw,144px)));margin:auto}.narrow{max-width:770px}.muted,.lede{color:var(--muted)}.lede{font-size:clamp(1rem,1.8vw,1.23rem);max-width:57ch}.stack{display:grid;gap:16px}.cluster{display:flex;flex-wrap:wrap;align-items:center;gap:12px}.section{padding-block:clamp(40px,7.5vw,100px)}.section+.section{border-top:1px solid var(--line)}.section-head{display:flex;justify-content:space-between;align-items:end;gap:20px;margin-bottom:27px}.section-head p{margin-top:9px}.mini{font-size:.86rem;color:var(--muted)}.tag{display:inline-flex;padding:4px 11px;border-radius:999px;background:var(--mint);color:var(--ink);font-weight:650;font-size:.82rem}.label{font:700 .77rem/1.4 var(--sans);letter-spacing:.105em;text-transform:uppercase;color:var(--deep)}.page-intro{padding-block:clamp(40px,8vw,104px) clamp(28px,4.6vw,58px);border-bottom:1px solid var(--line)}.page-intro h1{max-width:18ch;font-size:clamp(2.7rem,6.4vw,5.6rem)}.page-intro .lede{margin-top:17px}.skip{position:absolute;top:-100px;z-index:100}.skip:focus{top:10px;background:white;padding:10px}
.top{position:sticky;top:0;z-index:15;background:rgba(248,250,245,.97);border-bottom:1px solid var(--line)}.nav{width:min(1440px,calc(100% - 56px));min-height:77px;margin:auto;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:24px}.wordmark{font:900 24px/1 var(--sans);letter-spacing:-.055em;color:#12313d;text-decoration:none;white-space:nowrap}.wordmark span{color:var(--teal)}.navlinks{display:flex;justify-content:center;gap:clamp(10px,2vw,28px)}.nav a:not(.wordmark),.menu button{font-size:.92rem;font-weight:650;text-decoration:none;color:var(--ink)}.navlinks a[aria-current=page]{text-decoration:underline;text-decoration-color:var(--teal);text-decoration-thickness:2px}.navright{display:flex;align-items:center;gap:12px}.nav .partner{border:1px solid var(--line);border-radius:999px;padding:8px 14px}.menu{position:relative}.menu summary{cursor:pointer;list-style:none;display:grid;place-items:center;width:40px;height:40px;border:1px solid var(--line);border-radius:50%;font-size:20px}.menu summary::-webkit-details-marker{display:none}.menu[open] summary{background:var(--mint)}.menu-panel{position:absolute;right:0;top:calc(100% + 12px);min-width:220px;max-height:calc(100dvh - 86px);overflow:auto;padding:12px;background:white;box-shadow:0 18px 60px #102e2b24;border:1px solid var(--line);border-radius:14px;display:grid;gap:3px}.menu-panel a{padding:7px 10px}.menu-panel a:hover{background:var(--mint);border-radius:6px}.menu-panel .partner{justify-self:start;margin-top:4px}.preview{background:#eef3e8;border-bottom:1px solid var(--line);padding:7px 0;font-size:.8rem}.preview .shell{display:flex;justify-content:space-between;align-items:center;gap:10px}.preview button{font-size:inherit;border:0;background:none;color:var(--deep);text-decoration:underline;text-underline-offset:3px;padding:4px}
.btn{min-height:44px;display:inline-flex;align-items:center;justify-content:center;text-align:center;border-radius:999px;padding:10px 20px;border:1px solid var(--deep);font-weight:700;text-decoration:none;color:white;background:var(--deep);line-height:1.25}.btn:hover{background:#004e46;color:white}.btn.alt{color:var(--ink);background:transparent;border-color:#91aca0}.btn.alt:hover{background:var(--mint)}.btn.light{background:var(--lime);border-color:var(--lime);color:var(--ink)}.btn.light:hover{background:white}.btn.small{min-height:36px;padding:7px 13px;font-size:.86rem}.link-button{background:none;padding:0;border:0;color:var(--deep);text-decoration:underline;text-underline-offset:3px}
.hero{padding:clamp(40px,7vw,102px) 0;background:#eff6ee;border-bottom:1px solid var(--line);overflow:hidden}.hero-grid{display:grid;grid-template-columns:1.22fr .78fr;align-items:center;gap:clamp(24px,5vw,72px)}.hero h1{margin:0 0 21px;max-width:13ch}.hero h1 em{color:var(--deep);font-weight:500}.hero .lede{max-width:45ch}.hero .cluster{margin-top:28px}
.art{isolation:isolate;position:relative;display:grid;place-items:center;min-height:clamp(250px,36vw,460px);overflow:hidden;border-radius:8px 120px 8px 8px;background:#d9eee2}.art::before,.art::after{content:'';position:absolute;width:70%;aspect-ratio:1;border:1px solid #4f9d8775;border-radius:50%}.art::before{left:-17%;bottom:-24%}.art::after{right:-23%;top:-17%}.ticket{position:absolute;width:62%;aspect-ratio:1.7;display:flex;flex-direction:column;justify-content:space-between;padding:clamp(12px,2.5vw,30px);border-radius:12px;box-shadow:0 20px 35px #072e2333;mask:radial-gradient(circle at 0 50%,transparent 8px,#000 8.5px),radial-gradient(circle at 100% 50%,transparent 8px,#000 8.5px);mask-composite:intersect}.ticket.back{transform:translate(8%,-20%) rotate(13deg);background:var(--lime);border:1px solid #a2b96b}.ticket.front{transform:translate(-8%,10%) rotate(-13deg);background:#07594c;color:#effcf6;border:1px solid #0e725e}.ticket b{font:500 clamp(2.3rem,6.4vw,6rem)/.95 var(--serif);letter-spacing:-.1em}.ticket small{font-size:clamp(.6rem,1.05vw,.86rem);letter-spacing:.13em;text-transform:uppercase}.ticket.front::after{content:'';position:absolute;right:18%;top:0;bottom:0;border-left:1px dashed #c3e9d8b3}
.live-strip{display:grid;grid-template-columns:1fr auto;align-items:center;gap:20px;padding:23px 26px;background:white;border:1px solid var(--line);border-radius:10px}.live-strip strong{display:block;font-size:1.06rem}.live-strip p{margin:3px 0 0}.grid{display:grid;gap:18px;grid-template-columns:repeat(3,minmax(0,1fr))}.tile,.panel{background:white;border:1px solid var(--line);border-radius:12px;padding:clamp(17px,3vw,32px)}.tile{display:flex;flex-direction:column;gap:12px}.tile p{flex:1}.archive-tile{padding:0;overflow:hidden}.archive-tile .tile-body{padding:20px 23px;display:grid;gap:10px}.archive-mark{min-height:136px;padding:20px;display:grid;align-items:center;justify-items:center;background:var(--mint);font:500 3.4rem/1 var(--serif);color:var(--deep);letter-spacing:-.07em}.archive-tile:nth-child(3n + 2) .archive-mark{background:#e8edd0}.archive-tile:nth-child(3n) .archive-mark{background:#dceaf0}.band{background:var(--dark);color:white;padding:clamp(36px,6vw,72px) 0}.band p,.band .mini{color:#bee0d1}.band .section-head{margin:0}.band a:not(.btn){color:#d9f4ac}.how-preview{display:grid;grid-template-columns:.85fr 1.15fr;gap:clamp(28px,6vw,90px);align-items:start}.how-preview .lede{margin:12px 0 20px}.steps{list-style:none;padding:0;border-top:1px solid var(--line)}.steps>li{display:grid;grid-template-columns:44px 1fr;gap:12px;padding:18px 0;border-bottom:1px solid var(--line)}.step-no{display:grid;place-items:center;border-radius:50%;height:38px;width:38px;background:var(--mint);font-weight:700;color:var(--deep)}.steps h3{margin:4px 0 6px}.steps p{color:var(--muted)}
.split{display:grid;grid-template-columns:minmax(180px,.75fr) minmax(0,1.55fr);gap:clamp(20px,6vw,86px);align-items:start}.side-links{display:grid;gap:8px;position:sticky;top:96px}.side-links a{padding:8px 10px;background:#eef4ec;border-radius:5px;text-decoration:none}.faq-group+ .faq-group{margin-top:30px}.faq-group h2{margin:0 0 15px;font-size:2rem}.faq-item{border-top:1px solid var(--line)}.faq-item:last-child{border-bottom:1px solid var(--line)}.faq-item summary{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:14px 0;font-weight:680;cursor:pointer;list-style:none}.faq-item summary::after{content:'+';font-size:1.3rem;color:var(--deep)}.faq-item[open] summary::after{content:'−'}.faq-answer{color:var(--muted);padding:0 26px 17px 0}.faq-answer p+p,.legal p+p{margin-top:10px}.legal-content{display:grid;gap:18px;overflow-wrap:anywhere}.legal-content h2,.legal-content h3{font:700 1.22rem/1.25 var(--sans);letter-spacing:0;margin:0 0 7px}.legal .legal-divider{width:100%;border:0;border-top:1px solid var(--line)}.legal ul{padding-left:24px}
.contact-block{padding:clamp(30px,6vw,68px) 0;background:var(--mint);border-top:1px solid var(--line)}.contact-block .lede{margin:13px 0 17px}.contact-block .contact-grid{display:grid;grid-template-columns:.82fr 1.18fr;gap:clamp(22px,5vw,78px);align-items:start}.contact-block a{overflow-wrap:anywhere}.contact-form{display:grid;gap:15px}.contact-fields{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);align-items:stretch;gap:14px}.contact-fields .message{display:grid;grid-template-rows:auto 1fr}.contact-fields textarea{height:100%;min-height:125px}.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.wide{grid-column:1/-1}label{display:grid;gap:4px;font-size:.9rem;font-weight:650}input:not([type=checkbox],[type=radio]),textarea,select{padding:9px 10px;min-height:42px;width:100%;min-width:0;background:white;color:var(--ink);border:1px solid #aabeaf;border-radius:7px}textarea{min-height:105px;resize:vertical}.check{display:flex;align-items:start;gap:8px}.check input{margin-top:6px;accent-color:var(--deep)}.notice{padding:13px 15px;background:#edf6ee;border-left:3px solid var(--deep);border-radius:5px;font-size:.92rem}.notice[hidden]{display:none}
.flow{max-width:1060px}.flow .page-intro{padding-top:42px}.flow .page-intro h1{font-size:clamp(2.4rem,5vw,4.4rem)}.progress{display:grid;grid-template-columns:repeat(var(--count),minmax(0,1fr));gap:6px;list-style:none;padding:0;margin:25px 0}.progress li{border-top:3px solid var(--line);padding-top:5px;font-size:.8rem;color:var(--muted);overflow-wrap:anywhere}.progress li.done,.progress li[aria-current=step]{border-color:var(--deep);color:var(--deep)}.progress li[aria-current=step]{font-weight:750}.flow-grid{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,.8fr);gap:20px;align-items:start}.flow-grid aside p{margin-top:8px}.price{font-family:var(--serif);font-size:2.4rem;line-height:1.1}.ticket-numbers{display:flex;gap:10px;flex-wrap:wrap}.ticket-number{display:grid;place-items:center;background:var(--mint);color:var(--deep);border:1px dashed #73a99b;border-radius:10px;min-width:72px;min-height:62px;font:500 2.15rem var(--serif)}.summary-list{display:grid;grid-template-columns:1fr auto;gap:8px;margin:0}.summary-list dt,.summary-list dd{margin:0}.summary-list dd{font-weight:650}
.ops{display:grid;grid-template-columns:225px minmax(0,1fr);gap:25px;padding-block:35px 60px}.ops aside{align-self:start;display:grid;gap:5px;position:sticky;top:95px}.ops aside a{display:block;padding:8px 10px;text-decoration:none;border-radius:5px}.ops aside a[aria-current=page]{background:var(--mint);font-weight:700}.ops-head{margin-bottom:21px;display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:end}.ops-head h1{font-size:clamp(2.2rem,5vw,4rem);margin-top:7px}.ops-head p{margin-top:8px}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.stats>div{background:var(--mint);border-radius:8px;padding:12px}.stats b{display:block;font-size:1.35rem}.table-scroll{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap;font-size:.88rem}th,td{padding:10px 8px;border-block-end:1px solid var(--line)}thead th{color:var(--muted);background:#f0f6ee}.table-scroll a{margin-right:7px}.settings{display:grid;gap:13px}.settings details{background:white;border:1px solid var(--line);border-radius:8px;padding:13px 16px}.settings summary{cursor:pointer;font-weight:700}.settings .form-grid{margin-top:12px}.inventory{display:grid;grid-template-columns:repeat(auto-fill,minmax(40px,1fr));gap:5px}.inventory span{background:var(--mint);border-radius:5px;text-align:center;padding:5px;font-size:.84rem}.inventory .taken{background:#f8e4de;color:#87352b;text-decoration:line-through}
footer{background:var(--dark);color:#e6f3ed}.foot{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:20px;padding-block:35px}.foot .wordmark{color:white}.foot div{display:grid;align-content:start;justify-items:start;gap:8px}.foot a:not(.wordmark){color:#dceee1;font-size:.92rem}.foot small{color:#c5d8ce}.foot-tail{border-top:1px solid #416056;padding:13px 0 20px;color:#c5d8ce}.foot-tail a{color:inherit}
dialog{width:min(650px,calc(100% - 30px));max-height:calc(100dvh - 32px);overflow:auto;border:1px solid var(--line);border-radius:13px;background:var(--paper);color:var(--ink);padding:22px;box-shadow:0 25px 75px #0004}dialog::backdrop{background:#122e29a8}.dialog-head{display:flex;justify-content:space-between;align-items:start;gap:10px;margin-bottom:15px}.dialog-head h2{font-size:2rem}.routes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:13px}.routes .panel{padding:13px}.routes a{display:block;padding:4px 0}.bottom-text{margin-top:15px}
@media(max-width:1030px){.nav{gap:10px;width:calc(100% - 36px)}.navlinks{gap:12px}.nav a:not(.wordmark){font-size:.86rem}}
@media(max-width:900px){.navlinks,.navright>.partner{display:none}.nav{grid-template-columns:1fr auto;min-height:64px}.navright{justify-content:end}.hero-grid{gap:25px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.ops{grid-template-columns:170px 1fr}}
@media(max-width:690px){.hero-grid,.how-preview,.grid,.split,.contact-block .contact-grid,.flow-grid,.ops{grid-template-columns:1fr}.hero h1{max-width:13ch}.art{min-height:255px;border-top-right-radius:74px}.ticket{width:54%}.section-head,.live-strip{display:grid;align-items:start}.live-strip{grid-template-columns:1fr}.side-links,.ops aside{position:static;display:flex;flex-wrap:wrap}.ops aside a{padding:4px 7px;font-size:.85rem}.contact-fields{grid-template-columns:1fr}.foot{grid-template-columns:repeat(2,minmax(0,1fr))}.foot>div:first-child{grid-column:1/-1}.flow-grid aside{grid-row:1}.progress li{font-size:.68rem}.form-grid{grid-template-columns:1fr}.ticket.front b{font-size:3.4rem}}
@media(max-width:390px){.routes,.stats{grid-template-columns:1fr}.preview .shell{font-size:.74rem}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{animation:none!important}}

#toast{position:fixed;z-index:30;bottom:14px;left:50%;transform:translateX(-50%);width:max-content;max-width:calc(100% - 28px);background:#102f2a;color:white;border-radius:10px;padding:12px 16px;box-shadow:0 10px 24px #0004}
.campaign-picker-button{font-size:.92rem;font-weight:700;color:var(--ink);text-decoration:none;white-space:nowrap}.campaign-picker-button:hover{text-decoration:underline}.menu-panel .campaign-picker-button{text-align:left;padding:7px 10px}


:root{--ink:#192421;--muted:#526158;--teal:#00b8a9;--deep:#006e61;--line:#d3d7ce;--paper:#fcfbf5;--mint:#e3f2ea;--dark:#192e28;--sans:Arial,'Segoe UI',sans-serif}
.top{background:#fcfbf5}.nav{min-height:72px}.nav .wordmark{font-family:'Segoe UI',system-ui,sans-serif}.nav .partner{border-radius:5px}.menu summary{border-radius:5px}.preview{background:#f1eee6}.btn{border-radius:5px;padding-inline:17px}.btn.alt{border-color:#839c8f}.tag{border-radius:4px}
h1,h2{font-family:var(--sans);font-weight:770;line-height:.98;letter-spacing:-.065em}.section-head{align-items:start}.section-head p{margin-top:12px}
.ed-hero{padding:clamp(31px,6vw,82px) 0 clamp(24px,4vw,58px);border-bottom:1px solid var(--line)}.ed-head{display:grid;grid-template-columns:minmax(0,1fr) minmax(270px,.38fr);gap:clamp(20px,5vw,75px);align-items:end}.ed-head h1{font-size:clamp(3rem,8.6vw,8.15rem);max-width:12ch}.ed-head h1 span{display:block;color:var(--deep);font:500 1.06em/.9 var(--serif);font-style:italic;letter-spacing:-.075em}.ed-summary{display:grid;gap:20px;padding:0 0 10px 22px;border-left:1px solid var(--line)}.ed-summary .lede{font-size:clamp(1rem,1.5vw,1.18rem)}
.ed-band{background:#d6f1e5;margin-top:clamp(22px,4vw,46px);display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:16px;padding:clamp(15px,3vw,31px);border-left:5px solid var(--deep)}.ed-band h2{font-size:clamp(1.6rem,3vw,2.7rem);margin-bottom:5px}.ed-band .cluster{gap:8px}
.ed-guide{display:grid;grid-template-columns:1fr 1fr;gap:clamp(20px,6vw,100px);align-items:stretch}.ed-guide article,.ed-guide aside{padding:clamp(18px,4vw,45px) 0;border-top:1px solid var(--line)}.ed-guide aside{background:#efedf9;border-top:0;padding-inline:clamp(16px,4vw,45px)}.ed-guide h2{margin-bottom:16px}.ed-guide .lede{margin-bottom:19px}
.page-intro{padding-block:clamp(36px,6vw,80px) clamp(22px,4vw,44px)}.page-intro .shell{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,.7fr);align-items:end;gap:24px}.page-intro .shell>h1:only-child{grid-column:1/-1}.page-intro .lede{margin-top:0;border-left:2px solid #a6d8c5;padding-left:15px}
.ed-index{display:grid;border-top:1px solid var(--line)}.ed-archive-row{display:grid;grid-template-columns:56px minmax(0,1.1fr) minmax(0,.9fr) auto;align-items:center;gap:16px;padding:17px 0;border-bottom:1px solid var(--line)}.ed-archive-row .archive-mark{min-height:46px;min-width:53px;padding:5px;font-size:1.2rem;background:var(--mint)}.ed-archive-row a{white-space:nowrap}.ed-archive-row h3{font-size:clamp(1rem,2vw,1.45rem)}.ed-faq{display:grid;grid-template-columns:1fr 1fr;gap:32px;align-items:start}.ed-faq .faq-group{margin:0;padding:18px 0;border-top:3px solid var(--deep)}.ed-faq .faq-group h2{font-size:1.62rem}.ed-faq .faq-group:nth-child(2n){border-color:#a7a0cd}
.contact-block{background:#f0f3e8}.contact-block .panel,.flow .panel{border-radius:4px}.contact-block .contact-grid{grid-template-columns:.7fr 1.3fr}.contact-block h2{font-size:clamp(2rem,4vw,3rem)}.ops{grid-template-columns:1fr;gap:11px}.ops aside{position:static;display:flex;flex-wrap:wrap;align-items:center;background:#f0f3eb;border-block:1px solid var(--line);padding:8px;gap:4px}.ops aside a{padding:5px 7px;font-size:.83rem}.ops-head h1{font-size:clamp(2.3rem,6vw,4rem)}.inventory span,.panel,.tile{border-radius:5px}.flow .page-intro{border-bottom:0}
@media(max-width:720px){.ed-head,.ed-guide,.ed-faq,.page-intro .shell,.contact-block .contact-grid{grid-template-columns:1fr}.ed-summary{padding-left:0;border:0;gap:12px}.ed-band{grid-template-columns:1fr}.page-intro .lede{border:0;padding:0}.ed-archive-row{grid-template-columns:45px 1fr;gap:7px 12px}.ed-archive-row .archive-mark{grid-row:1/4;min-width:0}.ed-archive-row p,.ed-archive-row a{grid-column:2}.ed-faq{gap:14px}.ed-head h1{font-size:clamp(2.6rem,12vw,5.2rem)}}

:root{--dark:#006e61}
footer{background:var(--deep)}.foot-tail{border-color:#96cbbd;color:white;display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}.foot-tail img{display:block;width:120px;min-height:24px}.foot a:not(.wordmark),.foot small{color:white}.btn,.nav .partner,.tag,.menu summary{border-radius:6px}
.ed-head{align-items:start}.ed-head-copy{display:grid;gap:22px}.ed-summary{align-self:center;padding-block:0}.home-intro-actions{margin-top:2px}.ed-head h1 span,.page-intro h1 .accent{color:var(--deep);font-family:var(--serif);font-weight:500;font-style:italic}.page-intro h1 .accent{white-space:normal}.page-intro .shell{align-items:center}.page-intro h1{overflow-wrap:anywhere}
.campaign-grid{display:flex;justify-content:center;flex-wrap:wrap;align-items:stretch}.campaign-grid .archive-tile{width:calc((100% - 36px)/3);min-width:0}.archive-tile{display:flex;flex-direction:column;gap:0}.archive-tile .tile-body{display:flex;flex-direction:column;flex:1;gap:9px}.tile-body .prize{font-weight:700;color:var(--deep);flex:none}.tile-body .tile-action{margin-top:auto;align-self:start}.tile-art{display:grid;min-height:150px;place-items:center;position:relative;background:var(--mint);color:var(--deep);text-align:center;overflow:hidden}.tile-art b{font:italic 500 clamp(2.2rem,4vw,4.45rem)/1 var(--serif);position:relative}.tile-art::before{content:'';position:absolute;left:50%;width:135px;aspect-ratio:1;border:1px solid #a2cbbb;border-radius:50%;transform:translateX(-50%)}.tile-art img{display:block;width:100%;height:174px;object-fit:cover}.archive-tile:nth-child(3n+2) .tile-art{background:#efedf9}.archive-tile:nth-child(3n) .tile-art{background:#e8efe0}
.recent-index{margin-top:21px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding-block:13px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.recent-more{font-weight:700;color:var(--deep)}.payment-foot{display:flex;align-items:baseline;gap:9px;color:var(--muted);font-size:.95rem}.payment-lock{flex:none;width:13px;height:10px;border:1.5px solid currentColor;border-radius:2px;position:relative}.payment-lock::before{content:'';position:absolute;left:2px;right:2px;height:6px;bottom:100%;border:1.5px solid currentColor;border-bottom:0;border-radius:6px 6px 0 0}
.ops.manage-layout{grid-template-columns:minmax(0,1fr)}.manage-row{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(110px,.65fr) minmax(112px,.65fr) minmax(0,1.7fr);align-items:center;gap:12px;padding:13px 0;border-bottom:1px solid var(--line)}.manage-row:last-child{border:0}.manage-row h3{overflow-wrap:anywhere}.manage-row .cluster{gap:8px}.manage-columns{font-size:.86rem;font-weight:700;color:var(--muted)}
.entry-stats{grid-template-columns:repeat(2,minmax(0,1fr));width:min(420px,100%);margin-inline:auto;text-align:center}.entry-actions{justify-content:space-between}.entry-search{margin-bottom:5px}.entry-search>summary{cursor:pointer;color:var(--deep);font-weight:700}.entry-search form{margin-top:8px;display:flex;align-items:end;gap:8px;flex-wrap:wrap}.entry-search label{flex:1;min-width:min(200px,100%)}.paid-field{align-self:end;min-height:42px;align-items:center}.paid-field input{margin-top:0}
.inventory-toolbar{width:100%}.inventory-toolbar button{margin-left:auto}.campaign-feature{align-items:start}.campaign-poster{min-height:250px;aspect-ratio:4/5;display:grid;align-content:space-between;gap:20px;padding:25px;border-radius:5px;background:linear-gradient(145deg,#d7efe4,#eef3df);color:var(--ink);position:relative;overflow:hidden}.campaign-poster::before{content:'';position:absolute;border:1px solid #9dc5ad;width:76%;aspect-ratio:1;right:-12%;bottom:-13%;border-radius:50%}.campaign-poster strong{font:italic 500 clamp(2rem,5vw,4rem)/.98 var(--serif);position:relative;overflow-wrap:anywhere}.campaign-poster img{width:100%;height:100%;object-fit:contain;position:absolute;inset:0}.campaign-poster .tag{position:relative;justify-self:start}.campaign-progress{display:grid;gap:6px}.campaign-progress p{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}.campaign-progress progress{width:100%;height:12px;accent-color:var(--deep)}
.checkout-flat{max-width:790px;margin-inline:auto;grid-template-columns:minmax(0,1fr)}.checkout-flat>.panel{padding:clamp(16px,4vw,34px);background:var(--paper);border-color:var(--line)}.checkout-facts{border-block:1px solid var(--line);padding-block:12px}.answer-grid .answer{text-align:center;display:grid;justify-items:center;gap:8px;cursor:pointer;padding:15px}.answer input{margin:0}.answer:has(input:checked){background:var(--mint);border-color:var(--deep)}
.wheel-wrap{width:min(255px,84%);aspect-ratio:1;position:relative;margin:18px auto}.wheel-face{position:absolute;inset:0;border:6px solid #f7fbf6;border-radius:50%;box-shadow:0 0 0 1px #588f83,0 12px 22px #182e2623;background:conic-gradient(#007e6f 0deg 45deg,#d9ecdf 45deg 90deg,#168d7b 90deg 135deg,#bfded4 135deg 180deg,#0c655c 180deg 225deg,#dff0e4 225deg 270deg,#248e81 270deg 315deg,#eaf3dc 315deg);transform:rotate(22deg)}.wheel-face.is-spinning{animation:wheel-spin 1.15s cubic-bezier(.13,.6,.2,1) forwards}.wheel-face span{position:absolute;left:50%;top:50%;color:white;font-weight:800;text-shadow:0 1px 3px #103a32;transform:translate(-50%,-50%) rotate(calc(var(--slot)*45deg)) translateY(-82px) rotate(calc(var(--slot)*-45deg))}.wheel-pin{position:absolute;z-index:1;width:25px;height:25px;left:50%;top:-9px;transform:translateX(-50%);background:var(--deep);clip-path:polygon(0 0,100% 0,50% 100%)}.wheel-centre{position:absolute;inset:37%;display:grid;place-items:center;border-radius:50%;background:#fcfbf5;color:var(--deep);box-shadow:0 1px 10px #193e3840;font-weight:800}.center{text-align:center;justify-content:center}.ticket-numbers.center{justify-content:center}.result-layout>.panel{position:relative;overflow:hidden}.confetti{position:absolute;inset:0;pointer-events:none;overflow:hidden}.confetti i{position:absolute;left:var(--left);top:-14px;width:6px;height:11px;background:var(--color);animation:confetti-fall var(--duration) ease-out var(--delay) both}
@keyframes wheel-spin{to{transform:rotate(1136deg)}}@keyframes confetti-fall{to{transform:translate(var(--drift),370px) rotate(610deg);opacity:0}}
.picker-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:11px}.picker-tile{display:grid;gap:7px;padding:9px;border:1px solid var(--line);border-radius:6px;text-decoration:none;font-weight:700}.picker-tile .tile-art{padding:9px;min-height:86px}.picker-tile .tile-art b{font-size:2.15rem}.scenario-tools{grid-column:1/-1;display:flex;gap:7px;flex-wrap:wrap;padding:8px 0}.scenario-tools [aria-pressed=true]{background:var(--mint)}
@media(max-width:850px){.campaign-grid .archive-tile{width:calc((100% - 18px)/2)}.manage-row{grid-template-columns:repeat(2,minmax(0,1fr))}.manage-columns{display:none}.manage-row .cluster{grid-column:1/-1}.manage-row h3{grid-column:1/-1}}
@media(max-width:640px){.ed-head-copy{gap:14px}.ed-summary{align-self:start}.campaign-grid .archive-tile{width:100%}.campaign-feature .campaign-poster{max-width:370px;margin:auto;width:100%}.wheel-face span{transform:translate(-50%,-50%) rotate(calc(var(--slot)*45deg)) translateY(-68px) rotate(calc(var(--slot)*-45deg))}}
@media(prefers-reduced-motion:reduce){.confetti{display:none}.wheel-face.is-spinning{animation:none}}

.ed-head{grid-template-areas:"heading summary" "actions summary";row-gap:19px}.ed-head>h1{grid-area:heading}.ed-head>.ed-summary{grid-area:summary;align-self:start;margin-top:0}.ed-head>.home-intro-actions{grid-area:actions}.ed-head{grid-template-areas:"heading summary" "actions ."} .ed-head>.ed-summary{align-self:center}
@media(max-width:720px){.ed-head{grid-template-areas:"heading" "summary" "actions"}.ed-head>.ed-summary{align-self:start}}


.archive-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));align-items:stretch}
.archive-grid .archive-tile{width:auto}
.picker-tile .tile-art img{height:110px}
@media(max-width:850px){.archive-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:640px){.archive-grid{grid-template-columns:minmax(0,1fr)}}

.ed-head{row-gap:clamp(24px,3vw,42px)}
#contact-us.standalone-contact{background:var(--paper);border-top:0}
.entry-disabled{margin:0;padding:0;border:0;min-width:0;display:grid;gap:16px}
.entry-disabled :is(input:not([type=checkbox]),select){background:#eef0ec;color:#687571;border-color:#d4dbd5;opacity:1}
.entry-disabled .check{color:var(--muted)}
.entry-disabled :is(input,select,button){cursor:not-allowed}
.receipt-facts{grid-template-columns:max-content minmax(0,1fr);gap:8px 15px;overflow-wrap:anywhere}
.checkout-flat[data-step="checkout"]>.panel{background:#fff}
.picker-tiles{grid-template-columns:repeat(auto-fit,minmax(0,124px));justify-content:center}
.picker-tile{width:124px;padding:7px;font-size:.86rem}.picker-tile .tile-art{min-height:70px}.picker-tile .tile-art img{height:78px}
.reveal-wheel[hidden],.reveal-start[hidden],.reveal-result[hidden]{display:none!important}
.reveal-wheel .wheel-wrap{width:min(220px,82%);margin:0 auto 11px}
.reveal-wheel .wheel-face{border:10px solid #b9e0d4;box-shadow:0 18px 40px #143b3420,inset 0 0 0 1px #fff6;background:radial-gradient(circle at 30% 25%,#fff9,transparent 55%),radial-gradient(circle,transparent 60%,#12372f1c 61% 70%,transparent 71%),repeating-conic-gradient(from -90deg,#87caba 0deg 12deg,#deeee5 12deg 24deg);transform:rotate(0deg)}
.reveal-wheel .wheel-face::after{content:'';position:absolute;inset:12px;border-radius:50%;background:repeating-conic-gradient(from -90deg,#fff5 0 1deg,transparent 1deg 12deg)}
.reveal-wheel .wheel-centre{inset:calc(50% - 36px);border:7px solid #c1e3d9;background:radial-gradient(circle at 30% 30%,#fff,#edf4ee)}
.reveal-wheel .wheel-pin{background:#008273;filter:drop-shadow(0 4px 3px #143b3440)}
.reveal-start{margin:0 auto}.full-confetti{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:9999}


.motion-controls{display:flex;gap:9px;align-items:center;flex-wrap:wrap}
.motion-strip{height:3px;position:absolute;inset:auto 0 0;background:var(--deep);transform:scaleX(0);transform-origin:left;pointer-events:none}
.motion-strip[hidden]{display:none}
.motion-step-nav{display:flex;gap:6px;flex-wrap:wrap;padding:.25rem 0;margin-bottom:.35rem}
.motion-step-nav button{min-height:40px;min-width:40px;padding:5px;border:1px solid var(--line);border-radius:6px;color:var(--deep);background:var(--paper);font:700 .88rem var(--sans)}
.motion-step-nav button[aria-current="step"]{background:var(--deep);color:white;border-color:var(--deep)}
.motion-step-target{scroll-margin-top:112px}
.motion-step-target:focus-visible{outline:2px solid var(--deep);outline-offset:3px}
.motion-step-target[data-active]{background:linear-gradient(90deg,#d6f1e5,transparent 75%);border-radius:4px}
@media(prefers-reduced-motion:no-preference){
 body[data-motion=on] :is(.archive-tile,.picker-tile,.home-intro-actions .btn){transition:transform .22s ease,box-shadow .22s ease,border-color .22s ease,background-color .22s ease}
 body[data-motion=on] .archive-tile:focus-within,body[data-motion=on] .picker-tile:focus-visible{transform:translateY(-3px);box-shadow:0 10px 21px #163b3020;border-color:var(--deep)}
 body[data-motion=on] .tile-art b,body[data-motion=on] .tile-art img{transition:transform .32s cubic-bezier(.2,.7,.2,1)}
 body[data-motion=on] .faq-item[open] .faq-answer{animation:motion-in .24s ease both}
 body[data-motion=on] progress[data-motion-seen]::-webkit-progress-value{animation:motion-fill .75s cubic-bezier(.2,.72,.25,1)}
 body[data-motion=on] progress[data-motion-seen]::-moz-progress-bar{animation:motion-fill .75s cubic-bezier(.2,.72,.25,1)}
 @media(hover:hover){
  body[data-motion=on] :is(.archive-tile,.picker-tile):hover{transform:translateY(-4px);box-shadow:0 10px 21px #163b3020;border-color:var(--deep)}
  body[data-motion=on] :is(.archive-tile,.picker-tile):hover :is(.tile-art b,.tile-art img){transform:scale(1.045)}
  body[data-motion=on] .home-intro-actions .btn:hover{transform:translateY(-2px)}
  body[data-motion=on] .navlinks a{position:relative}
  body[data-motion=on] .navlinks a:not([aria-current])::after{content:'';position:absolute;inset:auto 0 -4px;height:1px;background:var(--deep);transform:scaleX(0);transform-origin:left;transition:transform .22s ease}
  body[data-motion=on] .navlinks a:not([aria-current]):hover::after{transform:scaleX(1)}
 }
}
@keyframes motion-in{from{opacity:.72}to{opacity:1}}
@keyframes motion-fill{from{clip-path:inset(0 100% 0 0)}to{clip-path:inset(0)}}


html{scroll-behavior:auto;scrollbar-gutter:stable}
:root{--paper:#f8feff}.top{background:var(--paper)}

:root{
 --paper:#f8feff;
 --ink:#16322e;
 --muted:#4d6663;
 --line:#c6dedb;
 --mint:#e1f1ed;
 --wash:#edf7f6;
 --wash-strong:#d5eeea;
 --wash-blue:#e8f2f6;
}
.top{background:var(--paper)}
.preview{background:var(--wash);border-color:var(--line)}
.ed-band{background:var(--wash-strong)}
.ed-guide aside{background:var(--wash-blue)}
.archive-tile:nth-child(3n+2) .tile-art{background:var(--wash-blue)}
.archive-tile:nth-child(3n) .tile-art{background:var(--wash-strong)}
.contact-block{background:var(--wash)}
#contact-us.standalone-contact{background:var(--paper)}
.side-links a,.ops aside,thead th{background:var(--wash)}
.notice{background:var(--wash)}
.ed-faq .faq-group:nth-child(2n){border-color:#86b9c8}
.tile-art::before{border-color:#accfc9}
.campaign-poster{background:linear-gradient(145deg,var(--wash-strong),var(--wash-blue))}
.campaign-poster::before{border-color:#a1c9c2}
.btn.alt{border-color:#7fa39e}
.btn.alt:hover,.menu-panel a:hover{background:var(--mint)}
input:not([type=checkbox],[type=radio]),textarea,select{border-color:#a6c3bf}
.entry-disabled :is(input:not([type=checkbox]),select){background:#edf3f3;border-color:#cadbdb}
.reveal-wheel .wheel-centre{background:radial-gradient(circle at 30% 30%,#fff,var(--wash))}


html{scrollbar-gutter:auto;scroll-behavior:auto}
.preview{display:none}.top{background:var(--concept-nav);border-bottom:1px solid #12463925}
#main{isolation:isolate;position:relative;overflow:hidden}
#main>section{position:relative;z-index:1}.scene{position:absolute;z-index:0;display:block;inset:0;width:100%;height:100%;pointer-events:none}
.ed-hero{padding:clamp(63px,7vw,105px) 0 clamp(58px,7.6vw,112px);border-color:#153a3028}
.ed-hero>.ed-head{display:flex;position:relative;flex-direction:column;align-items:flex-start;gap:19px;z-index:1}
.ed-hero .ed-head h1{position:relative;max-width:11ch;font-size:clamp(3rem,7.2vw,6.7rem);letter-spacing:-.071em}
.ed-hero .ed-head h1 span{white-space:nowrap}
.ed-hero .ed-summary{order:1;align-self:flex-start;max-width:44ch;border:0;padding:0}
.ed-hero .home-intro-actions{order:2;margin-top:5px}
.ed-hero::before{content:'';position:absolute;inset:0;background:linear-gradient(90deg,var(--veil, #f8fdf096),transparent 69%);pointer-events:none}
.ed-hero.spice-dark{--veil:#102c36bd}
.spice-dark .ed-head h1{color:#f6fff5}.spice-dark .ed-head h1 span{color:#b8ebc8}.spice-dark .ed-summary p{color:#e6f2eb}
.spice-dark .home-intro-actions .btn:not(.alt){background:#c9f1aa;color:#113c31;border-color:#c9f1aa}.spice-dark .home-intro-actions .btn.alt{color:#eef9f4;border-color:#abd0c3}
.ed-hero.spice-center{--veil:transparent}
.ed-hero.spice-center::before{background:radial-gradient(ellipse at 50% 47%,#fff7eb 0 18%,#fff7ebca 33%,transparent 68%)}
.ed-hero.spice-center>.ed-head{align-items:center;text-align:center}.ed-hero.spice-center .ed-summary{align-self:center}.ed-hero.spice-center .home-intro-actions{justify-content:center}
.archive-tile,.live-strip,.ed-guide article,.ed-guide aside{isolation:isolate}
.archive-tile{background:white;box-shadow:0 5px 20px #153d3210}
@media(max-width:720px){.ed-hero>.ed-head{gap:14px}.ed-hero::before{background:linear-gradient(90deg,var(--veil,#f8fdf0e3),transparent 96%)}.ed-hero .ed-head h1{font-size:clamp(2.8rem,10vw,4.5rem)}}
:root{--concept-nav:#d3efe4}:root{--concept-nav:#d3efe4}
body{background:#f5fbf7}
.ed-hero::before{background:linear-gradient(90deg,#f6fbf3bf 0%,#f4faf09e 36%,#f3faed46 52%,#f4faf000 68%)}
.ed-guide aside{background:#f8eeef;position:relative}
.ed-band{background:#f8eeef;border-left-color:#632631}
.archive-tile:nth-child(2n) .tile-art{background:#f8eeef}
.archive-tile:nth-child(3n) .tile-art{background:#d9eee7}
.ed-guide aside{box-shadow:inset 0 3px #632631}
.ed-guide article{background:#f5fbf7dd}
.section-head{position:relative}
.menu-panel{background:#f6fbf8}:root{--concept-nav:#033744;--ink:#172829;--muted:#475755;--line:#84979164}
body{background:#f4f3ef}
.ed-hero::before{background:linear-gradient(90deg,#f4f6f2cf 0%,#f4f6f290 37%,#f4f6f231 51%,transparent 69%)}
.ed-hero{border-color:#586e6735}
.ed-guide article{background:#f4f3ef}
.ed-guide aside,.ed-band{background:#eddde0;border-color:#632631}
.ed-guide aside{box-shadow:inset 0 3px #632631}
.archive-tile .tile-art,.campaign-grid .archive-tile .tile-art{background:#e5eff1}
.archive-tile:nth-child(3n+2) .tile-art{background:#f2e5dd}
.archive-tile:nth-child(3n) .tile-art{background:#e5eff1}
.archive-tile{background:#fff;border-color:#83938f48;box-shadow:0 7px 22px #1835340e}
.tile-art b{color:#033744;border-color:#03374443}
footer{background:#033744}.foot-tail{border-color:#aaccc88a}
.menu-panel{background:#faf9f5}

.top .nav .navlinks>a:not(.wordmark),.top .navlinks>button,.top .nav .navright>.partner:not(.wordmark),.top .navright summary,.top .wordmark{color:#f8fbf8}.top .nav .navright>.partner,.top .navright summary{border-color:#ffffff50}.top .menu[open] summary{color:#033744}:root{--concept-nav:#033744;--line:#8eaab063}
body{background:#edf6f7}
.ed-hero::before{background:linear-gradient(90deg,#f8fcfcd9 0%,#f8fcfc9c 36%,#f8fcfc38 53%,transparent 70%)}
.ed-hero{border-color:#608b8d49}
.ed-guide article{background:transparent}
.ed-guide aside,.ed-band{background:#dcecef;border-color:#a3442c}
.ed-guide aside{box-shadow:inset 0 3px #a3442c}
.archive-tile .tile-art,.campaign-grid .archive-tile .tile-art{background:#f2e5dd}
.archive-tile:nth-child(3n+2) .tile-art{background:#ecd0c4}
.archive-tile:nth-child(3n) .tile-art{background:#dcecef}
.archive-tile .tile-art b{color:#a3442c;border-color:#a3442c54}
.ed-guide aside :is(h2,h3){color:#14292c}.ed-guide aside :is(p,a){color:#394e50}.ed-hero::before{background:linear-gradient(90deg,#f4f6f2cf 0%,#f4f6f290 37%,#f4f6f231 51%,transparent 69%)}
:root{--concept-nav:#d7e9e8}
.top{background:#d7e9e8;border-color:#8aafb15c}
.top .nav .navlinks>a:not(.wordmark),.top .navlinks>button,.top .nav .navright>.partner:not(.wordmark),.top .navright summary,.top .wordmark{color:#17363a}
.top .nav .navright>.partner,.top .navright summary{border-color:#28585c54}
footer{background:#d7e9e8;color:#17363a}
.foot .wordmark,.foot a:not(.wordmark),.foot small,.foot-tail,.foot-tail a{color:#17363a}
.foot-tail{border-color:#8aafb176}
.ed-guide aside,.ed-band{background:#f7e9e2;border-color:#a3442c}
.ed-guide aside{box-shadow:inset 0 3px #a3442c}
.foot-tail .dmca-badge{font-size:.8rem;text-decoration:none;border:1px solid #28585c54;border-radius:4px;padding:4px 8px}.foot-tail .dmca-badge:hover{text-decoration:underline}body[data-entrant-theme]{--entrant-sea:#e7f2ef;--entrant-ivory:#f2efe5;--entrant-blue:#e3edf1;--entrant-rose:#f7e9e2;--entrant-coral:#a3442c;--entrant-line:#bfd1d1;--entrant-paper:#fbfdfc}
body[data-entrant-theme] #main :is(.page-intro,.contact-block){--line:var(--entrant-line)}
body[data-entrant-theme] #main .page-intro{background:linear-gradient(104deg,#f5f8f2 3%,var(--entrant-sea) 64%,#d9e8e7 100%);border-bottom:1px solid var(--entrant-line)}
body[data-entrant-theme=live] #main .page-intro{background:var(--entrant-sea)}
body[data-entrant-theme=past] #main .page-intro,body[data-entrant-theme=archive] #main .page-intro{background:var(--entrant-blue)}
body:is([data-entrant-theme=terms],[data-entrant-theme=privacy]) #main .page-intro{background:var(--entrant-ivory)}
body[data-entrant-theme] #main .page-intro .lede{border-color:#9dbfbd}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main :is(.campaign-grid,.archive-grid) .tile-art{background:var(--entrant-rose)}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main :is(.campaign-grid,.archive-grid) .archive-tile:nth-child(3n+2) .tile-art{background:#ecd0c4}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main :is(.campaign-grid,.archive-grid) .archive-tile:nth-child(3n) .tile-art{background:var(--entrant-blue)}
body[data-entrant-theme=live] #main .section+.section{background:var(--entrant-ivory);box-shadow:0 0 0 100vmax var(--entrant-ivory);clip-path:inset(0 -100vmax)}
body[data-entrant-theme] #main .contact-block{background:var(--entrant-sea)}
body[data-entrant-theme=contact] #main #contact-us.standalone-contact{background:transparent}
body[data-entrant-theme] #main .contact-block .panel{background:var(--entrant-paper);border-color:var(--entrant-line);box-shadow:0 8px 25px #12383a0d}
body[data-entrant-theme] #main .side-links a{background:var(--entrant-sea);border-color:var(--entrant-line)}
body[data-entrant-theme] #main .ed-faq .faq-group{border-color:#5d8f91}
body[data-entrant-theme] #main .ed-faq .faq-group:nth-child(2n){border-color:var(--entrant-coral)}
body[data-entrant-theme] #main .faq-item[open]{background:var(--entrant-paper)}
body[data-entrant-theme] #main .flow .page-intro{background:transparent;border:0;position:relative;isolation:isolate}
body[data-entrant-theme] #main .flow .page-intro::before{content:"";position:absolute;inset:0;left:calc((100% - 100vw)/2);right:calc((100% - 100vw)/2);background:linear-gradient(104deg,#f5f8f2 3%,var(--entrant-sea) 64%,#d9e8e7 100%);z-index:-1}
body[data-entrant-theme] #main .flow :is(.campaign-feature>.panel,.checkout-flat>.panel){background:var(--entrant-paper);border-color:var(--entrant-line);box-shadow:0 8px 25px #12383a0d}
body[data-entrant-theme] #main .flow .campaign-poster{background:linear-gradient(145deg,var(--entrant-sea),var(--entrant-blue))}
body[data-entrant-theme] #main .flow .campaign-poster strong{font-size:clamp(1.8rem,3vw,2.9rem);overflow-wrap:normal;word-break:normal;max-width:100%}
body[data-entrant-theme=demo] #main .grid{grid-template-columns:repeat(2,minmax(0,1fr))}body[data-entrant-theme=demo] #main .grid>article:last-child{display:none}@media(max-width:690px){body[data-entrant-theme=demo] #main .grid{grid-template-columns:1fr}}
body[data-entrant-theme] #main .flow .answer:has(input:checked){background:var(--entrant-sea);border-color:var(--deep)}
body[data-entrant-theme] #main .flow :is(.checkout-facts,.campaign-progress){border-color:var(--entrant-line)}
body[data-entrant-theme] #main .flow .checkout-facts{background:var(--entrant-ivory);padding-inline:14px}
body[data-entrant-theme] #main .flow .notice{background:var(--entrant-sea)}
body[data-entrant-theme] #main .flow .result-layout .ticket-number{background:var(--entrant-rose);border-color:#debaa9;color:#6b362b}
body[data-entrant-theme] #main .reveal-wheel .wheel-face{border-color:#c5dcda;background:radial-gradient(circle at 30% 25%,#fff9,transparent 55%),radial-gradient(circle,transparent 60%,#12372f1c 61% 70%,transparent 71%),repeating-conic-gradient(from -90deg,#91b3b7 0deg 11.25deg,#dcebea 11.25deg 22.5deg,#d6b6aa 22.5deg 33.75deg,#e8e9e1 33.75deg 45deg)}
body[data-entrant-theme] #main .reveal-wheel .wheel-centre{background:radial-gradient(circle at 30% 30%,#fff,var(--entrant-sea))}
.entrant-preview-open{display:none}body[data-entrant-theme] .entrant-preview-open{display:block;position:fixed;right:max(12px,env(safe-area-inset-right));bottom:max(12px,env(safe-area-inset-bottom));z-index:20;padding:8px 12px;border:1px solid #9bb9ba;border-radius:7px;background:#fafcfc;color:#16363b;font:700 .78rem var(--sans);box-shadow:0 4px 20px #16363b1a;cursor:pointer}
body[data-entrant-theme] #preview-index .routes>div:last-child{display:none}
body[data-entrant-theme=home] #main .ed-hero .ed-summary{max-width:none}
body[data-entrant-theme=home] #main .ed-hero .ed-summary .lede{font-size:clamp(.84rem,3.65vw,1.0625rem)}
body[data-entrant-theme=home] #main .ed-hero .ed-summary .lede span{display:block;white-space:nowrap}
body[data-entrant-theme=home] #main .live-section-intro,body[data-entrant-theme=live] #main .page-intro .lede{font-size:clamp(1.075rem,1.3vw,1.19rem)}
body[data-entrant-theme] #candidate-campaign-picker{background:var(--entrant-sea);border-color:var(--entrant-line)}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main{background:var(--entrant-ivory)}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main .page-intro{background:var(--entrant-sea);border-color:var(--entrant-line)}
body[data-entrant-theme] #main .flow .page-intro{background:transparent;border:0}
body[data-entrant-theme] #main .flow .page-intro::before{background:var(--entrant-sea);border-bottom:1px solid var(--entrant-line)}
body[data-entrant-theme] #main :is(.contact-block,.side-links a,.flow .checkout-facts){background:var(--entrant-blue)}
body[data-entrant-theme=live] #main .section+.section{background:var(--entrant-blue);box-shadow:0 0 0 100vmax var(--entrant-blue)}
body[data-entrant-theme] #main .flow .campaign-poster{background:var(--entrant-blue)}
body[data-entrant-theme=contact] #main #contact-us.standalone-contact{background:transparent}
.entrant-preview-open,body[data-entrant-theme] .entrant-preview-open{display:block}
body[data-entrant-theme] #preview-index .routes>div:last-child{display:block}:root{--hero-light-teal:#f4f6f2;--stats-teal:#c5dfdb;--received-teal:#b9ddd5}
body[data-entrant-theme]{--entrant-ivory:var(--hero-light-teal)}
body[data-entrant-theme] #candidate-campaign-picker{background:var(--hero-light-teal)}
body[data-entrant-theme=live] #main>.section+.section{background:var(--hero-light-teal);box-shadow:0 0 0 100vmax var(--hero-light-teal)}
#main .how-layout .steps{max-width:900px;text-align:left}
#main .faq-layout .ed-faq{gap:clamp(20px,4vw,56px)}
#main .admin-entry-stats>div{background:var(--stats-teal);border:1px solid #a7c7c1;color:#153d3a}
body[data-entrant-theme] #main .flow .result-layout .ticket-number{background:var(--received-teal);border-color:#91b9b0;color:#103f39}body[data-entrant-theme]:not([data-entrant-theme=home]) #main>.ticket-scene{z-index:0}
body[data-entrant-theme=live] #main>.section+.section{background:transparent;box-shadow:none;clip-path:none}.ticket-reference-frame{position:fixed;left:-300vw;top:0;visibility:hidden;pointer-events:none}
.ticket-reference-frame .ed-hero .ed-summary{max-width:none}
.ticket-reference-frame .ed-hero .ed-summary .lede{font-size:clamp(.84rem,3.65vw,1.0625rem)}
.ticket-reference-frame .ed-hero .ed-summary .lede span{display:block;white-space:nowrap}
.ticket-reference-frame .live-section-intro{font-size:clamp(1.075rem,1.3vw,1.19rem)}
footer .foot-tail{display:grid;justify-content:center;justify-items:center;gap:6px;padding:12px 0 17px;font-size:.72rem;line-height:1.4;text-align:center}
footer .foot-tail .footer-copyright{white-space:nowrap}
footer .foot-tail .footer-email{overflow-wrap:anywhere}
footer .foot-tail .dmca-badge{padding:0;border:0;font-size:.68rem;line-height:1.15;text-decoration:none;justify-self:center;max-width:100%}
footer .foot-tail .dmca-badge img{display:block;width:96px;height:auto;min-height:0}
footer .foot-tail .dmca-badge img[hidden],footer .foot-tail .dmca-badge span[hidden]{display:none}
footer .foot-tail .dmca-badge span{display:block;padding:3px 6px;border:1px solid #7c9d9e;border-radius:3px}@media(max-width:720px){
body[data-entrant-theme=home] #main{--mobile-home-heading:clamp(1.7rem,6.4vw,2.4rem);--mobile-home-copy:clamp(.84rem,3.65vw,1.0625rem)}
body[data-entrant-theme=home] #main :is(.section-head h2,.ed-guide h2){font-size:var(--mobile-home-heading);line-height:1.06}
body[data-entrant-theme=home] #main :is(.ed-hero .ed-summary .lede,.section-head p,.ed-guide .lede){font-size:var(--mobile-home-copy);line-height:1.5}
#main .entries-table-panel .entry-actions{display:flex;align-items:flex-start;justify-content:space-between;column-gap:8px;row-gap:6px}
#main .entries-table-panel :is(.entry-actions>.cluster,.entry-bulk-actions){display:flex;flex-wrap:wrap;gap:5px;align-items:center}
#main .entries-table-panel :is(.entry-actions,.entry-bulk-actions) .btn{padding:5px 7px;min-height:33px;font-size:clamp(.65rem,2.7vw,.73rem);line-height:1.15;white-space:nowrap}
#main .entries-table-panel .entry-bulk-actions{padding-top:2px}
}@media(max-width:720px){
body[data-entrant-theme] .shell,.ticket-reference-frame .shell{width:calc(100% - 36px)}
body[data-entrant-theme] .nav{min-height:59px;width:calc(100% - 36px)}
body[data-entrant-theme] .nav .wordmark{font-size:clamp(1.15rem,5.7vw,1.5rem)}
body[data-entrant-theme] .menu>summary{width:44px;height:44px}
body[data-entrant-theme] .menu-panel{width:min(70vw,300px);max-height:calc(100dvh - 78px)}
body[data-entrant-theme] .menu-panel :is(a,button){min-height:42px;display:flex;align-items:center}
body[data-entrant-theme] #main>.section,.ticket-reference-frame>.section{padding-block:30px}
body[data-entrant-theme] #main .page-intro{padding-block:26px 24px}
body[data-entrant-theme] #main .page-intro .shell{gap:10px;align-items:start}
body[data-entrant-theme] #main .page-intro h1{font-size:clamp(2rem,8.4vw,3.6rem);overflow-wrap:normal}
body[data-entrant-theme] #main .page-intro .lede{font-size:1rem;line-height:1.5}
body[data-entrant-theme=home] #main .ed-hero,.ticket-reference-frame .ed-hero{padding-block:39px 48px}
body[data-entrant-theme=home] #main .ed-hero>.ed-head,.ticket-reference-frame .ed-hero>.ed-head{gap:15px}
body[data-entrant-theme=home] #main .ed-hero h1,.ticket-reference-frame .ed-hero h1{font-size:clamp(2.48rem,10.7vw,4.4rem);line-height:.99}
body[data-entrant-theme=home] #main .ed-hero::before{background:linear-gradient(91deg,#f4f6f2e6 0%,#f4f6f2b0 43%,#f4f6f24d 65%,transparent 86%)}
body[data-entrant-theme] #main .home-intro-actions{gap:8px}
body[data-entrant-theme] #main .home-intro-actions .btn{min-height:44px;padding:9px clamp(10px,3vw,16px)}
body[data-entrant-theme] #main .section-head h2{font-size:clamp(1.7rem,6.4vw,2.4rem)}
body[data-entrant-theme] #main :is(.campaign-grid,.archive-grid),.ticket-reference-frame :is(.campaign-grid,.archive-grid){display:flex;flex-wrap:wrap;justify-content:center;align-items:stretch;gap:12px}
body[data-entrant-theme] #main :is(.campaign-grid,.archive-grid)>.archive-tile,.ticket-reference-frame :is(.campaign-grid,.archive-grid)>.archive-tile{flex:0 1 calc((100% - 12px)/2);width:calc((100% - 12px)/2);min-width:0;max-width:267px}
body[data-entrant-theme] #main :is(.campaign-grid,.archive-grid)>.archive-tile:only-child,.ticket-reference-frame :is(.campaign-grid,.archive-grid)>.archive-tile:only-child{flex-basis:min(100%,300px);width:min(100%,300px);max-width:300px}
body[data-entrant-theme] #main .archive-tile .tile-body,.ticket-reference-frame .archive-tile .tile-body{padding:11px;gap:7px}
body[data-entrant-theme] #main .archive-tile .tile-body :is(h3,p),.ticket-reference-frame .archive-tile .tile-body :is(h3,p){overflow-wrap:anywhere;font-size:clamp(.83rem,3.35vw,1rem);line-height:1.36}
body[data-entrant-theme] #main .archive-tile h3,.ticket-reference-frame .archive-tile h3{font-size:clamp(.95rem,3.8vw,1.08rem)}
body[data-entrant-theme] #main .archive-tile .tile-art,.ticket-reference-frame .archive-tile .tile-art{min-height:0;aspect-ratio:1.56}
body[data-entrant-theme] #main .archive-tile .tile-art img,.ticket-reference-frame .archive-tile .tile-art img{height:100%;position:absolute;inset:0}
body[data-entrant-theme] #main .archive-tile .tile-art::before{width:63%;max-width:110px}
body[data-entrant-theme] #main .archive-tile .tile-body .tag{white-space:normal;font-size:.64rem}
body[data-entrant-theme] #main .archive-tile .tile-action,.ticket-reference-frame .archive-tile .tile-action{width:100%;white-space:normal;text-align:center;justify-content:center;min-height:44px;padding:6px;font-size:.78rem;line-height:1.22}
body[data-entrant-theme] #main .ed-guide{gap:24px}
body[data-entrant-theme] #main .faq-layout .ed-faq{grid-template-columns:minmax(0,1fr);gap:13px}
body[data-entrant-theme] #main .ed-faq .faq-group{margin-top:0}
body[data-entrant-theme] #main :is(.form-grid:not(.answer-grid),.contact-fields,.contact-block .contact-grid,.flow-grid){grid-template-columns:minmax(0,1fr)}
body[data-entrant-theme] #main .answer-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
body[data-entrant-theme] #main :is(input:not([type=radio],[type=checkbox]),select,textarea){font-size:16px;min-height:44px}
body[data-entrant-theme] #main .flow .panel{padding:17px}
body[data-entrant-theme] #main .flow .campaign-poster:not(:has(img)){aspect-ratio:1.54;min-height:184px;padding:18px;margin-inline:auto;width:min(100%,370px)}
body[data-entrant-theme] #main .flow .campaign-poster:has(img){max-width:390px;width:100%;margin-inline:auto}
body[data-entrant-theme] #main .progress{display:flex;gap:5px;margin-block:18px;counter-reset:mobile-step}
body[data-entrant-theme] #main .progress li{counter-increment:mobile-step;flex:1;min-width:0;font-size:0;padding-top:5px}
body[data-entrant-theme] #main .progress li::before{content:counter(mobile-step);font-size:.74rem;font-weight:700;display:grid;place-items:center;width:24px;height:24px;border-radius:50%;background:#e7f2ef;color:#164641}
body[data-entrant-theme] #main .progress li[aria-current=step]{flex:2.45;font-size:.70rem;line-height:1.3}
body[data-entrant-theme] #main .progress li[aria-current=step]::before{display:none}
body[data-entrant-theme] #main .flow .summary-list{column-gap:10px}
body[data-entrant-theme] #main .flow .cluster .btn{min-height:44px}
body[data-entrant-theme] #candidate-campaign-picker{max-width:calc(100% - 28px)}
body[data-entrant-theme] .foot{gap:16px}
body[data-entrant-theme] .foot>div:first-child{grid-column:1/-1}
body[data-entrant-theme] .entrant-preview-open{font-size:.72rem;padding:7px 9px}
}
@media(max-width:360px){body[data-entrant-theme] .shell,.ticket-reference-frame .shell{width:calc(100% - 28px)}body[data-entrant-theme] #main .archive-tile .tile-body{padding:9px}}
@media(max-width:720px){
#main .entries-table-panel .table-scroll table{font-size:.76rem;line-height:1.35}
#main .entries-table-panel .table-scroll :is(th,td){padding:6px 4px}
#main .entries-table-panel .table-scroll :is(th,td):first-child{padding-inline:3px}
#main .entries-table-panel .table-scroll td:nth-child(3){white-space:normal;min-width:6em;max-width:9.5em;overflow-wrap:anywhere}
#main .entries-table-panel .table-scroll td:nth-child(4){white-space:normal;min-width:8.3em;max-width:11.5em;overflow-wrap:anywhere}
#main .entries-table-panel .table-scroll td:last-child{white-space:normal;min-width:6.9em;max-width:8em}
#main .entries-table-panel .table-scroll td:last-child a{display:inline-block;margin-right:3px;min-height:22px}
#main .entries-table-panel .table-scroll td .tag{font-size:.69rem;padding-inline:5px}
}
body[data-entrant-theme=home] .wrap{width:100%;max-width:none;padding:0;margin:0}
body[data-entrant-theme=home] #main.card{background:transparent;width:100%;max-width:none;border:0;box-shadow:none;border-radius:0;padding:0;margin:0}
body[data-entrant-theme=home] #main .ed-hero .ed-head{margin-inline:auto}
body[data-entrant-theme=home] #main .recent-index .mobile-count{display:none}
@media(min-width:721px){body[data-screen=home] #main .archive-grid>.archive-tile:nth-child(n+4){display:none}}
@media(max-width:720px){body[data-entrant-theme=home] #main .recent-index .desktop-count{display:none}body[data-entrant-theme=home] #main .recent-index .mobile-count{display:inline}}
body .footer{width:100vw;margin-inline:calc((100% - 100vw)/2);margin-top:0;padding:0;text-align:left;background:#d7e9e8;color:#17363a}
.footer .shell{width:min(1200px,calc(100% - 56px));margin-inline:auto}
.footer .foot{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:20px;padding-block:35px}
.footer .foot>div{display:grid;align-content:start;justify-items:start;gap:8px}
.footer .foot .wordmark{font:900 24px/1 Arial,sans-serif;letter-spacing:-.055em;color:#17363a;text-decoration:none}
.footer .foot .wordmark span{color:#00b8a9}
.footer .foot a:not(.wordmark){font-size:.92rem}
.footer .foot :is(a,small),.footer .foot-tail a{color:#17363a}
.footer .foot-tail{display:grid;justify-content:center;justify-items:center;gap:6px;padding:12px 0 17px;border-top:1px solid #8aafb176;font-size:.72rem;line-height:1.4;text-align:center}
.footer .foot-tail .footer-copyright{white-space:nowrap}
.footer .foot-tail .footer-email{overflow-wrap:anywhere}
.footer .foot-tail .dmca-badge{padding:0;border:0;justify-self:center}
.footer .foot-tail .dmca-badge img{display:block;width:96px;height:auto;min-height:0}
@media(max-width:720px){.footer .shell{width:calc(100% - 36px)}.footer .foot{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.footer .foot>div:first-child{grid-column:1/-1}}
body:is([data-entrant-theme=home],[data-entrant-theme=live],[data-entrant-theme=past],[data-entrant-theme=how],[data-entrant-theme=faqs],[data-entrant-theme=contact],[data-entrant-theme=terms],[data-entrant-theme=privacy])>.wrap{width:100%;max-width:none;margin:0;padding:0}
body:is([data-entrant-theme=home],[data-entrant-theme=live],[data-entrant-theme=past],[data-entrant-theme=how],[data-entrant-theme=faqs],[data-entrant-theme=contact],[data-entrant-theme=terms],[data-entrant-theme=privacy])>.wrap>#main{width:100%;max-width:none;padding:0;margin:0;border:0;border-radius:0;box-shadow:none}
body .footer .shell{width:min(1240px,calc(100% - clamp(32px,10vw,144px)))}
body[data-entrant-theme] .footer .shell{width:min(1240px,calc(100% - 56px))}
body[data-entrant-theme] #main>.page-intro>.shell{padding-inline:0}
body[data-entrant-theme] .contact-trap{position:absolute;left:-9999px}
body[data-entrant-theme] #main .contact-form .contact-fields>.stack{min-width:0}
body[data-entrant-theme] #main .contact-form .message textarea{height:100%}
body[data-entrant-theme] #main .contact-form input,body[data-entrant-theme] #main .contact-form textarea{width:100%}
body[data-entrant-theme=faqs] #main .faq-item summary{padding:14px 0}
body[data-entrant-theme=faqs] #main .faq-item summary::after{content:"+"}
body[data-entrant-theme=faqs] #main .faq-item[open] summary::after{content:"-"}
body[data-entrant-theme=faqs] #main .faq-item{border-top:1px solid var(--line);border-bottom:0}
body[data-entrant-theme=faqs] #main .faq-item:last-child{border-bottom:1px solid var(--line)}
body:has(#main>.flow)>.wrap{width:100%;max-width:none;margin:0;padding:0}
body:has(#main>.flow)>.wrap>#main{width:100%;max-width:none;padding:0;margin:0;border:0;border-radius:0;box-shadow:none}
#main .journey-content .campaign-identity{display:none}
#main .journey-content .embedded-payment-heading{display:none}
body:is([data-entrant-theme=confirm],[data-entrant-theme=reveal]) #main .journey-content .hero h1{display:none}
#main .journey-content #multi-numbers{padding-inline:0}
#main .journey-content .reveal-wheel .wheel-face{width:auto;height:auto}
#main .journey-content .skill-option{display:grid;justify-items:center;align-content:center;gap:8px;text-align:center}
#main .journey-content .skill-option input[type=radio]{position:static;margin:0;opacity:1;width:18px;height:18px}
#main .journey-content .skill-option span{display:block;width:auto;padding:0}
@media(max-width:720px){#main .journey-content .answer-grid{grid-template-columns:repeat(2,minmax(0,1fr))}#main .journey-content .skill-actions .btn{min-width:0}}
#main .journey-content .ticket-numbers{display:flex;flex-wrap:wrap;justify-content:center;gap:8px}
#main .journey-content .result-layout .ticket-number{font-variant-numeric:tabular-nums}
#main .journey-content .hero{min-width:0}
#main .journey-content :is(.campaign-soldout-status,.banner-comingsoon){display:none}
body:has(#main>.ops)>.wrap,body:has(#main>.page-intro)>.wrap{width:100%;max-width:none;padding:0;margin:0}
body:has(#main>.ops)>.wrap>#main,body:has(#main>.page-intro)>.wrap>#main{width:100%;max-width:none;padding:0;border:0;border-radius:0;box-shadow:none}
#main .workspace-content>.row:first-child:empty,#main .workspace-logout,#main .workspace-content>.admin-edit-header h1{display:none}
#main .workspace-content>.entry-summary{margin-top:0}
#main .entries-table-panel .entry-summary>div{min-width:0}
#main .entries-table-panel .entry-records-table tr[hidden]{display:none}
#main .manage-panel>details>form{margin-block:14px}
#main .manage-table{overflow-wrap:anywhere}
#main .inventory-actions{text-align:right}
#main .receipt-actions .receipt-action{padding:0;border:0;display:flex;flex-direction:column}
@media(max-width:720px){body[data-entrant-theme] .footer .shell{width:calc(100% - 36px)}}
@media(max-width:360px){body[data-entrant-theme] .footer .shell{width:calc(100% - 28px)}}

body .site-preview-header,body .footer{background:#d7e9e8}
body .site-preview-header .nav{width:min(1440px,calc(100% - 48px));gap:clamp(10px,1.75vw,24px)}
body .site-preview-header .nav .nav-links{gap:clamp(8px,1.05vw,16px)}
body .site-preview-header .nav .nav-links :is(a,.campaign-picker-trigger){position:relative;border:0;border-radius:0;padding:8px 0;background:transparent;box-shadow:none;line-height:1.25;text-decoration:none}
body .site-preview-header .nav .nav-links :is(a,.campaign-picker-trigger)::after{content:"";position:absolute;inset:auto 0 3px;height:2px;background:#008578;transform:scaleX(0);transform-origin:left;transition:transform .2s ease}
body .site-preview-header .nav .nav-links :is(a,.campaign-picker-trigger):is(:hover,:focus-visible)::after{transform:scaleX(1)}
body .site-preview-header .nav :is(.nav-partner,.nav-menu summary){min-height:44px;display:inline-grid;place-items:center;align-self:center;line-height:1.15}
body .site-preview-header .nav .nav-menu summary{width:44px;padding:0}
body .site-preview-header .nav .nav-menu-icon{margin:0}
body .site-preview-header .nav .nav-menu>.menu-panel{width:min(75vw,330px);min-width:0;padding:10px;border-radius:6px}
body .site-preview-header .nav .nav-menu>.menu-panel :is(a,button){min-height:42px}
body .footer .foot .wordmark{color:#111;font-size:clamp(25px,2vw,29px)}
body .footer .foot .wordmark span{color:#00b8a9}
body .footer .foot small{font-size:.95rem}
body .footer .foot a:not(.wordmark),body #main .ed-guide aside a{
  text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:4px;
  transition:text-decoration-thickness .18s ease,text-shadow .18s ease
}
body .footer .foot a:not(.wordmark):is(:hover,:focus-visible),body #main .ed-guide aside a:is(:hover,:focus-visible){text-decoration-thickness:2px;text-shadow:.25px 0 currentColor,-.25px 0 currentColor}
body #main :is(.editorial-actions .btn,.guide-action){font-weight:800;padding-inline:clamp(17px,2.1vw,28px)}
body #main .archive-tile .tile-art::before,body .campaign-picker-card .tile-art::before{content:none}
body #main .archive-tile .tile-art img,body .campaign-picker-card img{display:block;width:100%;height:100%;object-fit:contain;object-position:center}
body #main .archive-tile .tile-action{width:auto;align-self:center;justify-content:center;min-height:38px;padding:6px 12px;max-width:100%;font-weight:750}
body #main .archive-tile .tile-action:not(.alt){color:#fff;background:var(--deep);border-color:var(--deep)}
body #main .archive-tile .tile-action:not(.alt):hover{background:#004e46}
body[data-entrant-theme=home] #main{background:#f4f6f2}
body[data-entrant-theme]:not([data-entrant-theme=home]) #main,
body:is([data-screen=admin_charities],[data-screen=partner_login]) #main:has(>.login-heading),
body:is([data-screen=admin_charities],[data-screen=partner_login]) #main>.login-heading{background:#e7f2ef}
body[data-entrant-theme] #main .flow .page-intro::before{background:transparent}
body[data-entrant-theme=contact] #main #contact-us.standalone-contact{background:transparent}
body[data-entrant-theme] #main>.ticket-scene{z-index:0}
body[data-entrant-theme] #main>.ticket-scene~*{z-index:1}
body[data-entrant-theme] #main .flow .panel.journey-content{background:#fff}
body[data-entrant-theme=question] #main.page-skill{background:#e7f2ef !important;border:0 !important}
body[data-entrant-theme] #main .flow .campaign-poster{display:block;min-height:0;aspect-ratio:auto;padding:0;background:transparent;border:0;box-shadow:none}
body[data-entrant-theme] #main .flow .campaign-poster::before{content:none}
body[data-entrant-theme] #main .flow .campaign-poster img{display:block;width:100%;height:auto;object-fit:contain;border:0;border-radius:5px}
#main .campaign-form .entry-controls{min-width:0;margin:0;padding:0;border:0}
#main .campaign-form .entry-controls:disabled input,#main .campaign-form .entry-controls:disabled select{background:#f0f2f1;opacity:.78}
#main .journey-content .campaign-progress progress{display:block;width:100%;height:9px;accent-color:var(--deep)}
#main .journey-content .campaign-progress p{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
#main .motion-step-nav a{min-height:40px;min-width:40px;display:inline-grid;place-items:center;padding:5px;border:1px solid var(--line);border-radius:6px;color:var(--deep);background:var(--paper);font:700 .88rem var(--sans);text-decoration:none}
#main .motion-step-nav a[aria-current="step"]{background:var(--deep);color:white;border-color:var(--deep)}
#main .motion-step-target:target{background:linear-gradient(90deg,#d6f1e5,transparent 75%);border-radius:4px}
@media(max-width:900px){
  body .site-preview-header .nav{width:calc(100% - 36px)}
  body .site-preview-header .nav .nav-partner{display:none}
}
@media(max-width:720px){
  body .site-preview-header .nav .nav-menu>.menu-panel{right:0;width:min(78vw,340px)}
  body #main .archive-tile .tile-action{font-size:.78rem;min-height:38px}
  body[data-entrant-theme] #main .flow .campaign-poster{max-width:370px;margin-inline:auto}
}
@media(prefers-reduced-motion:reduce){
  body .site-preview-header .nav .nav-links :is(a,.campaign-picker-trigger)::after,body .footer .foot a,body #main .ed-guide aside a{transition:none}
}


body #main .archive-tile .tile-art{min-height:0;aspect-ratio:1.56;position:relative;overflow:hidden}
body #main .archive-tile .tile-art img{position:absolute;inset:-4% auto auto 50%;width:auto;max-width:none;height:108%;transform:translateX(-50%);object-fit:contain}
body #main .archive-tile .tile-body{gap:9px}
body #main .archive-tile .tile-body h3,body #main .archive-tile .tile-body .prize,body #main .archive-tile .tile-description{display:-webkit-box;-webkit-box-orient:vertical;overflow:hidden;line-height:1.35}
body #main .archive-tile .tile-body :is(h3,.prize){block-size:2.7em;-webkit-line-clamp:2}
body #main .archive-tile .tile-description{block-size:4.05em;-webkit-line-clamp:3}
body[data-entrant-theme] #main .archive-tile .tile-body{gap:6px}
body #main .archive-tile .tile-body .prize{block-size:auto;max-block-size:2.7em}
body #main .archive-tile .tile-body .prize+.tile-description{margin-top:0}
#main .campaign-agreement{font:inherit;font-size:.84rem;line-height:1.5;text-align:center}
#main .campaign-agreement a{text-decoration:underline;text-underline-offset:.15em}
#main .campaign-entry-actions{justify-content:center}
#main .campaign-progress p span{font-family:inherit;font-size:inherit;font-weight:700}
#main .question-actions{position:relative;display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);align-items:center;gap:6px}
#main .question-actions .question-back{grid-column:1;justify-self:start;font-size:.8rem;padding-inline:clamp(5px,2vw,12px);white-space:nowrap}
#main .question-actions button{grid-column:2;justify-self:center}
@media(max-width:720px){
  body[data-entrant-theme] #main .campaign-grid>.archive-tile:only-child{flex-basis:calc((100% - 12px)/2);width:calc((100% - 12px)/2);max-width:267px}
  body[data-entrant-theme=home] #live-campaigns .campaign-grid>.archive-tile:only-child{flex-basis:100%;width:100%;max-width:none}
  #main .question-actions button{font-size:clamp(.68rem,3.4vw,.9rem);padding-inline:clamp(6px,2vw,13px);white-space:nowrap}
}
@media(max-width:360px){
  #main .question-actions .question-back{font-size:.69rem;padding-inline:4px;gap:3px;min-width:0;max-width:100%;justify-content:center}
  #main .question-actions button{padding-inline:5px}
}


body[data-entrant-theme] #main .journey-heading{display:grid;grid-template-columns:minmax(0,1fr);gap:clamp(12px,2vw,24px);align-items:center}
body[data-entrant-theme] #main .journey-heading.has-campaign-logo{grid-template-columns:auto minmax(0,1fr)}
body[data-entrant-theme] #main .journey-logo{display:block;width:clamp(46px,7vw,86px);height:clamp(46px,7vw,86px);object-fit:contain}
body[data-entrant-theme] #main .journey-heading-copy{min-width:0}
body[data-entrant-theme] #main .journey-heading h1{margin:0}
body[data-entrant-theme] #main .journey-progress{display:grid;grid-template-columns:repeat(var(--count),minmax(0,1fr));gap:6px;min-height:0;height:auto;padding:0;margin:25px 0;list-style:none;overflow:visible;border:0;border-radius:0;background:none;box-shadow:none}
body[data-entrant-theme] #main .journey-progress li{min-width:0;border-top:3px solid var(--line);padding-top:5px;font-size:.8rem;color:var(--muted);overflow-wrap:anywhere}
body[data-entrant-theme] #main .journey-progress li:is(.done,[aria-current="step"]){border-color:var(--deep);color:var(--deep)}
body[data-entrant-theme] #main .journey-progress li[aria-current="step"]{font-weight:750}
body[data-entrant-theme] #main .flow .campaign-poster{display:grid;min-height:250px;aspect-ratio:4/5;align-content:space-between;gap:20px;padding:25px;background:var(--entrant-blue);border-radius:5px;overflow:hidden}
body[data-entrant-theme] #main .flow .campaign-poster.has-poster{display:block;min-height:0;aspect-ratio:auto;padding:0;background:transparent}
body[data-entrant-theme] #main .flow .campaign-poster img{display:block;width:100%;height:auto;object-fit:contain;border-radius:5px}
#main .journey-content .campaign-form .check{display:flex;align-items:start;gap:8px}
#main .journey-content .campaign-form .check input,#main .journey-content .question-form .answer input{margin:0;accent-color:var(--deep)}
#main .journey-content .campaign-form .check input{margin-top:4px}
#main .journey-content .question-form .answer-grid{grid-template-columns:repeat(var(--answer-columns,2),minmax(0,1fr))}
#main .journey-content .question-form .answer{min-width:0;min-height:66px}
#main .journey-content .question-image{display:block;width:min(100%,360px);height:auto;margin-inline:auto;border-radius:5px}
#main .journey-content .ticket-numbers.center,#main .journey-content .confirmation-links,#main .journey-content .confirmation-receipt{justify-content:center}
#main .stripe-frame-panel{min-width:0}
#main #stripe-payment{width:100%;min-width:0;background:#fff}
#main .checkout-screen-label{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
@media(max-width:720px){
  body[data-entrant-theme] #main .journey-progress{display:flex;gap:5px;margin-block:18px;counter-reset:mobile-step}
  body[data-entrant-theme] #main .journey-progress li{flex:1;font-size:0}
  body[data-entrant-theme] #main .journey-progress li[aria-current="step"]{flex:2.45;font-size:.70rem;line-height:1.3}
  #main .journey-content .question-form .answer-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}


body[data-entrant-theme] #main .archive-tile .tile-art{aspect-ratio:1529 / 2048}
body[data-entrant-theme] #main .archive-tile .tile-art img{position:absolute;inset:0;width:100%;height:100%;max-width:none;transform:none;object-fit:cover;object-position:center}
body[data-entrant-theme] #main .flow .campaign-poster.has-poster{display:block;align-self:start;position:relative;min-height:0;max-width:100%;width:100%;overflow:visible}
body[data-entrant-theme] #main .flow .campaign-poster.has-poster img{position:static;display:block;width:100%;max-width:100%;height:auto;visibility:visible}
#main .campaign-agreement{display:block}
#main .campaign-agreement a{display:inline;white-space:normal}
#main .campaign-agreement a{text-decoration:underline;text-underline-offset:3px}
#main .campaign-terms-panel{padding:clamp(16px,3vw,26px);border:1px solid var(--line);border-radius:6px;background:var(--card);text-align:start;overflow-wrap:anywhere}
#main .campaign-terms-panel>h2{font:700 clamp(1.05rem,2.6vw,1.25rem)/1.3 var(--sans);letter-spacing:normal;margin:0 0 .75em}
#main :is(.campaign-rich-text,.about-editor){font-family:var(--sans);font-size:1rem;line-height:1.55;text-align:start;overflow-wrap:anywhere}
#main :is(.campaign-rich-text,.about-editor) :is(p,ol,ul,blockquote){margin-block:0 .65em}
#main :is(.campaign-rich-text,.about-editor) :is(ol,ul){padding-inline-start:1.9em;list-style-position:outside}
#main :is(.campaign-rich-text,.about-editor) ol{list-style-type:decimal}
#main :is(.campaign-rich-text,.about-editor) ul{list-style-type:disc}
#main :is(.campaign-rich-text,.about-editor) li{margin-block:.22em;padding-inline-start:.15em}
#main :is(.campaign-rich-text,.about-editor) li>:is(p,ul,ol){margin-block:.2em}
#main :is(.campaign-rich-text,.about-editor) :is(h3,h4){font:700 1.12em/1.35 var(--sans);letter-spacing:normal;margin-block:.75em .35em}
#main :is(.campaign-rich-text,.about-editor) blockquote{margin-inline-start:.5em;padding-inline-start:1em;border-inline-start:2px solid var(--line)}
#main :is(.campaign-rich-text,.about-editor)>:last-child{margin-bottom:0}
body:is([data-entrant-theme=entry],[data-entrant-theme=question],[data-entrant-theme=checkout],[data-entrant-theme=reveal],[data-entrant-theme=confirm]) #main{background:#e7f2ef}
#main .journey-content .reveal-controls .reveal-start{justify-self:center}
#main .journey-content .reveal-numbers{padding:0;list-style:none}
#main .journey-content .reveal-numbers:empty{display:none}
#main .journey-content .reveal-result .ticket-numbers{justify-content:center}
#main .journey-content .reveal-result .ticket-number:empty{display:none}
#main .journey-content .reveal-wheel .wheel-wrap{width:min(220px,82%);height:auto;aspect-ratio:1;margin:0 auto 11px}
#main .journey-content .reveal-wheel .wheel-face{position:absolute;inset:0;width:auto;height:auto}
#main .journey-content .reveal-actions>.btn{justify-self:center;margin:0}
#main .journey-content .link-button{width:auto}
body:is([data-screen=admin_charity_entries],[data-screen=partner_entries]),body:is([data-screen=admin_charity_entries],[data-screen=partner_entries]) #main{background:#f4f6f2}
body:is([data-screen=admin_charity_entries],[data-screen=partner_entries]) .entries-table-panel{background:#fff}
#main .number-inventory .inventory-toolbar{justify-content:space-between}
#main .number-inventory .inventory-sections{gap:24px}
#main .number-inventory h2{font-size:clamp(1.35rem,3vw,2rem);margin-bottom:10px}
#main :is(.number-inventory,.live-board) .ticket-chip{color:#146249;background:#dcf3e6;border-color:#b4d6c6;font-variant-numeric:tabular-nums}
#main :is(.number-inventory,.live-board) .ticket-chip.ticket-taken{color:#8c2934;background:#f8e0e1;border-color:#e8bec1;text-decoration:line-through}
body.live-dashboard-page,#main.live-dashboard-card,#main .live-board:fullscreen{background:#e7f2ef}
#main.live-dashboard-card{width:100%;max-width:none;box-shadow:none;border:0}
@media(max-width:720px){body[data-entrant-theme] #main .flow .campaign-poster.has-poster{max-width:390px;margin-inline:auto}}


:root{--site-bar-color:#d7e9e8;--live-section-color:#f4f6f2}
body .site-preview-header,body .footer{background:var(--site-bar-color)}
body .site-preview-header{border-bottom-color:var(--site-bar-color)}
body.editorial:not(.live-dashboard-page){
  display:flex;flex-direction:column;min-height:100vh;min-height:100dvh
}
body.editorial:not(.live-dashboard-page)>.site-preview-header{flex-shrink:0}
body.editorial:not(.live-dashboard-page)>.wrap{
  flex:1 0 auto;display:flex;flex-direction:column;padding-bottom:0
}
body.editorial:not(.live-dashboard-page)>.wrap>.footer{
  flex:1 0 auto;padding-bottom:env(safe-area-inset-bottom,0px)
}

body>.wrap>#main{margin-top:0}
body #main .left-ticket-overlay{position:absolute;left:0;z-index:0;pointer-events:none}
body[data-entrant-theme=home] #main .ed-hero{overflow:visible}
body[data-entrant-theme=home] #main .ed-hero>.ed-head{z-index:1}
body[data-screen=admin_charities]:has(#main>.manage-layout),body[data-screen=admin_charities] #main:has(>.manage-layout){background:var(--live-section-color)}
body[data-screen=admin_charities] #main .manage-panel{background:#fff}
body:is([data-screen=admin_charities],[data-screen=partner_login]) .wrap>#main>.page-intro{margin-top:0;border-top:0}
body[data-entrant-theme] #main .journey-heading h1{max-width:none}
body[data-entrant-theme] #main .journey-heading .journey-logo{align-self:center;justify-self:start}
body #main .archive-tile .tile-body .campaign-tile-title{display:flex;align-items:center;gap:8px;min-width:0}
body #main .campaign-tile-title>span{min-width:0;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;overflow-wrap:anywhere}
body #main .campaign-tile-logo{position:static;flex:0 0 auto;width:clamp(23px,4vw,30px);height:clamp(23px,4vw,30px);object-fit:contain}
body:is([data-screen=admin_charity_entries],[data-screen=partner_entries]) #main .ops>aside{background:var(--live-section-color)}
#main .entries-topline{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:start;gap:8px 12px}
#main .entries-top-actions{justify-content:flex-end;gap:5px}
#main .entries-table-panel .entry-search{margin:0}
#main .entries-table-panel .entry-search-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:8px}
#main .entries-table-panel .entry-search-fields label{min-width:0}
#main .entries-table-panel .entry-search-fields input{min-width:0;width:100%}
#main .entries-table-panel :is(.entries-topline,.entry-toolbar,.entry-bulk-actions,.entry-import-disclosure) .btn{border-radius:6px}
#main .entries-table-panel .entry-records-table tr[hidden]{display:none}
@media(max-width:350px){
  #main .entries-topline{grid-template-columns:minmax(0,1fr)}
  #main .entries-top-actions{justify-content:flex-start}
}


html{scrollbar-gutter:stable}
body #main .ops>aside[aria-label="Workspace navigation"]{background:transparent}
#main .entries-top-actions{position:relative}
#main .entries-top-actions .entry-import-disclosure{margin:0}
#main .entries-top-actions .entry-import-disclosure>form{
  position:absolute;z-index:5;inset:auto 0 auto auto;width:min(360px,calc(100vw - 48px));
  background:#fff;box-shadow:0 8px 25px #12383a22;
}
#main .entries-top-actions .live-dashboard-link{background:var(--deep);border-color:var(--deep);color:#fff;border-radius:6px}
#main .entries-top-actions .live-dashboard-link:hover{background:#004e46;border-color:#004e46}
#main .confirmation-thanks{color:var(--muted)}


body[data-entrant-theme] #main{position:relative;isolation:isolate;container-type:inline-size}
body[data-entrant-theme] #main>.public-art{position:absolute;z-index:0;inset:0;overflow:clip;pointer-events:none}
body[data-entrant-theme] #main>:not(.public-art){position:relative;z-index:1}
body[data-entrant-theme=home]{overflow-x:clip}
body[data-entrant-theme] #main .art-ticket{
  position:absolute;left:var(--x);width:var(--art-ticket-width,24.2cqw);height:auto;overflow:visible;
  transform:translate(-50%,-50%);pointer-events:none;
}
body[data-entrant-theme] #main:not([data-art-ready]) .art-ticket,
body[data-entrant-theme=home] #main:not([data-art-ready]) .spin-spectrum{visibility:hidden}
.art-ticket text{font:italic 21px Georgia,serif}
.art-stub{filter:drop-shadow(0 5px 6px #133d3c40)}
.ticket-trail-end{display:contents}
:is(.stub-lead,.stub-left-two,.stub-left-three,.stub-low-one,.stub-low-three){--x:6.8%}
:is(.stub-right-one,.stub-right-two,.stub-right-three,.stub-low-two,.stub-low-four){--x:93.2%}
.stub-lead{--page-y:10%}
.stub-left-two{--page-y:30%}
.stub-left-three{--page-y:50%}
.stub-low-one{--page-y:70%}
.stub-low-three{--page-y:89%}
.stub-right-one{--page-y:17%}
.stub-right-two{--page-y:37%}
.stub-right-three{--page-y:57%}
.stub-low-two{--page-y:77%}
.stub-low-four{--page-y:93%}
body[data-entrant-theme=home] #main .ed-hero{background:linear-gradient(115deg,#f4f6f2,#d9e8e7)}
body[data-entrant-theme=home] #main .hero-art{position:absolute;inset:0;pointer-events:none}
.spin-spectrum{position:absolute;left:87.5%;top:33.333%;width:102cqw;height:auto;transform:translate(-50%,-50%);overflow:visible}
body[data-entrant-theme=home] #main .ed-hero>.stub-lead{z-index:1}
body[data-entrant-theme=home] #main .ed-hero>.ed-head{z-index:2}
#demo-result[hidden],#demo-reveal[hidden],#demo-result [hidden]{display:none}
@media(max-width:720px){
  body #main .archive-tile .tile-description{
    display:block;overflow:visible;block-size:auto;min-block-size:0;
    font-size:clamp(.72rem,2.95vw,.85rem);line-height:1.3;overflow-wrap:anywhere;
    -webkit-line-clamp:unset;
  }
  body #main .archive-tile .tile-description :is(p,li){font-size:inherit;line-height:inherit}
}


@media(max-width:1050px){
  body .site-preview-header .nav{grid-template-columns:minmax(0,1fr) auto}
  body .site-preview-header .nav .nav-links{display:none}
}
@media(max-width:365px){
  body .site-preview-header .nav .nav-partner{display:none}
}
#main .number-inventory{width:min(100%,1000px);margin-inline:auto;padding:clamp(10px,2vw,22px)}
#main .number-inventory .inventory-sections{display:grid;gap:12px;min-width:0}
#main .number-group{min-width:0;padding:clamp(9px,1.5vw,16px);border:1px solid #bfd1d1;border-radius:6px;background:#f7fcfa}
#main .number-group-taken{border-color:#ead0d3;background:#fcf3f4}
#main .number-group-available{border-color:#b4d6c6;background:#edf8f1}
#main .number-group h2{display:flex;align-items:center;gap:8px;margin:0 0 8px;font:700 1rem/1.3 var(--sans)}
#main .number-count{font-size:.76rem;min-width:2em;text-align:center;color:#355a54;background:#fff;border-radius:99px;padding:2px 6px}
#main .number-group .inventory-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,38px),1fr));gap:4px}
#main .number-group .ticket-chip{display:grid;min-height:29px;place-items:center;padding:3px;font-size:clamp(.74rem,1.3vw,.88rem);font-weight:650;line-height:1.2}

</style>{% endraw %}
</head>
   {% set design_page = demo_screen or {"home":"home","live_campaigns":"live","past_campaigns":"past","how_it_works":"how","faqs":"faqs","contact":"contact","terms":"terms","privacy":"privacy","charity_page":"entry","skill_gate":"question","authorise_hold":"checkout","embedded_payment":"checkout","hold_success":"reveal","ticket_order_finish":"reveal","success":"confirm","automatic_confirmation":"confirm","no_donation_done":"confirm","continue_without_donating":"confirm","confirm_payment":"confirm","donation_success":"confirm"}.get(request.endpoint) %}
{% if design_page == "reveal" and step_current is defined and step_current and step_current == step_total %}{% set design_page = "confirm" %}{% endif %}
<body class="editorial {{ layout_mode }}" data-screen="{{ request.endpoint }}"{% if design_page %} data-entrant-theme="{{ design_page }}"{% endif %}>
       <header class="top site-preview-header"><nav class="nav">
         <a class="logo" href="{{ url_for('home') }}">
           <strong class="wordmark">Get<span>My</span>Number</strong>
         </a>
          {% macro main_nav_links() %}
            <button type="button" class="link-button campaign-picker-button campaign-picker-trigger" aria-haspopup="dialog"
                    aria-controls="campaign-picker">Enter Campaign</button>
            <a href="{{ url_for('live_campaigns') }}">Live Campaigns</a>
            <a href="{{ url_for('past_campaigns') }}">Past Campaigns</a>
            <a href="{{ url_for('how_it_works') }}">How It Works</a>
            <a href="{{ url_for('faqs') }}">FAQs</a>
            <a href="{{ url_for('contact') }}">Contact Us</a>
          {% endmacro %}
          <div class="navlinks nav-links">{{ main_nav_links() }}</div>
          <div class="navright nav-actions">
            <a class="nav-partner pill" href="{{ url_for('partner_login') }}">Partner Log In</a>
            <details class="menu nav-menu">
              <summary aria-label="Menu">
                <span class="nav-menu-icon" aria-hidden="true"><span></span><span></span><span></span></span>
              </summary>
              <div class="menu-panel">
                {{ main_nav_links() }}
                <a href="{{ url_for('terms') }}">Terms and Conditions</a>
                <a href="{{ url_for('privacy') }}">Privacy</a>
                <a class="nav-menu-partner pill" href="{{ url_for('partner_login') }}">Partner Log In</a>
              </div>
            </details>
          </div>
       </nav></header>
       <dialog id="campaign-picker" class="campaign-picker" aria-labelledby="campaign-picker-title"
               data-url="{{ url_for('live_campaign_choices') }}">
         <div class="dialog-head campaign-picker-heading">
           <h2 id="campaign-picker-title">Enter Campaign</h2>
           <button type="button" class="btn small alt campaign-picker-close" autofocus>Close</button>
         </div>
         <p class="muted campaign-picker-status" role="status"></p>
         <div class="campaign-picker-cards"></div>
       </dialog>
     <div class="wrap">

    <section class="card {{ page_class or '' }}" id="main">{% if design_page %}<div class="public-art" aria-hidden="true">{% if design_page != "home" %}<svg class="art-ticket stub-lead" viewBox="-50 -24 100 48"><g transform="rotate(12.03)"><path d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#f4f6f2"/><g opacity="0.33"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#033744"/><path d="M-27 -22.56V22.56" fill="none" stroke="#faf3eb" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#faf3eb" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#faf3eb" text-anchor="middle" dominant-baseline="central">82</text></g></g></svg>{% endif %}<svg class="art-ticket stub-right-one" viewBox="-50 -24 100 48"><g transform="rotate(-12.61)"><g opacity="0.54"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#ecd0c4"/><path d="M27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-44" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="-11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">41</text></g></g></svg><svg class="art-ticket stub-right-two" viewBox="-50 -24 100 48"><g transform="rotate(13.18)"><g opacity="0.43"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#033744"/><path d="M27 -22.56V22.56" fill="none" stroke="#faf3eb" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-44" y="-17.76" width="65" height="35.52" fill="none" stroke="#faf3eb" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="-11.5" y="0" fill="#faf3eb" text-anchor="middle" dominant-baseline="central">27</text></g></g></svg><svg class="art-ticket stub-left-two" viewBox="-50 -24 100 48"><g transform="rotate(-13.18)"><g opacity="0.69"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#ecd0c4"/><path d="M-27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">36</text></g></g></svg><svg class="art-ticket stub-left-three" viewBox="-50 -24 100 48"><g transform="rotate(8.59)"><g opacity="0.49"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#f2e5dd"/><path d="M-27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">59</text></g></g></svg><svg class="art-ticket stub-right-three" viewBox="-50 -24 100 48"><g transform="rotate(-9.17)"><g opacity="0.55"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#f2e5dd"/><path d="M27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-44" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="-11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">64</text></g></g></svg><div class="ticket-trail-end"><svg class="art-ticket stub-low-one" viewBox="-50 -24 100 48"><g transform="rotate(11)"><g opacity="0.62"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#dcecef"/><path d="M-27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">53</text></g></g></svg><svg class="art-ticket stub-low-two" viewBox="-50 -24 100 48"><g transform="rotate(-14)"><g opacity="0.4"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#033744"/><path d="M27 -22.56V22.56" fill="none" stroke="#faf3eb" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-44" y="-17.76" width="65" height="35.52" fill="none" stroke="#faf3eb" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="-11.5" y="0" fill="#faf3eb" text-anchor="middle" dominant-baseline="central">76</text></g></g></svg><svg class="art-ticket stub-low-three" viewBox="-50 -24 100 48"><g transform="rotate(-10)"><g opacity="0.6"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#ecd0c4"/><path d="M-27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">18</text></g></g></svg><svg class="art-ticket stub-low-four" viewBox="-50 -24 100 48"><g transform="rotate(12)"><g opacity="0.65"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#dcecef"/><path d="M27 -22.56V22.56" fill="none" stroke="#033744" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-44" y="-17.76" width="65" height="35.52" fill="none" stroke="#033744" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="-11.5" y="0" fill="#033744" text-anchor="middle" dominant-baseline="central">94</text></g></g></svg></div></div>{% endif %}
    {% set workspace = {"admin_charities":"Manage campaigns","edit_charity":"Edit campaign","admin_charity_entries":"Campaign entries","partner_entries":"Campaign entries","admin_charity_users":"Partner users","admin_new_entry":"Add entry","partner_new_entry":"Add entry","admin_edit_entry":"Edit entry","partner_edit_entry":"Edit entry","entry_receipts":"Send receipts","campaign_inventory":"Taken and available numbers"}.get(request.endpoint) %}
    {% if request.endpoint == "admin_charities" and not ok %}{% set workspace = none %}{% endif %}
    {% if workspace %}
    {% set partner_workspace = request.path.startswith("/partner") %}
    <div class="shell ops{% if request.endpoint == "admin_charities" %} manage-layout{% endif %}">
    <aside aria-label="Workspace navigation">
    <strong>{{ "Partner workspace" if partner_workspace else "Admin workspace" }}</strong>
    {% if partner_workspace %}<a href="{{ url_for('partner_entries', slug=session.get('partner_slug')) }}">Partner entries</a><a href="{{ url_for('partner_logout') }}">Log out</a>
    {% else %}<a href="{{ url_for('admin_charities') }}">Manage campaigns</a><a href="{{ url_for('admin_logout') }}">Log out</a>{% endif %}
    </aside><section>
    <header class="ops-head"><div><p class="label">{{ "Partner workspace" if partner_workspace else "Admin workspace" }}</p><h1>{{ workspace }}</h1>
    {% if charity is defined %}<p class="muted">{{ charity.name }}</p>{% endif %}</div></header>
    <div class="workspace-content">
    {% endif %}
    {% set journey = design_page in ("entry", "question", "checkout", "reveal", "confirm") and charity is defined %}
    {% if journey %}
    {% set heading_names = {"entry": charity.name, "question": "Answer a campaign question", "checkout": "Checkout", "reveal": "Get your number", "confirm": "Thank You!"} %}
    <div class="shell flow">
    <header class="page-intro journey-heading{% if journey_logo %} has-campaign-logo{% endif %}">{% if journey_logo %}<img class="journey-logo" src="{{ campaign_artwork_url(charity.slug, journey_logo, 'campaign_receipt_logo') }}" decoding="async" alt="">{% endif %}<div class="journey-heading-copy">{% if design_page != "entry" %}<p class="label">{{ charity.name }}</p>{% endif %}<h1>{{ heading_names[design_page] }}</h1></div></header>
    {% if demo_screen %}<p class="notice demo-notice"><strong>Campaign demo.</strong> No card details, payments or entries are recorded. <a href="{{ url_for('admin_charities') }}">Back to Manage Campaigns</a></p>{% endif %}
    {% if step_current is defined and step_current %}
    {% set stages = ["Campaign & entry"] + (["Campaign question"] if charity.skill_enabled else []) + ["Checkout"] + ([] if charity.fixed_price_enabled else ["Get your number"]) + ["Confirmation"] %}
    <ol class="progress journey-progress" aria-label="Entry progress" style="--count:{{ stages|length }}">
      {% for stage in stages %}<li{% if loop.index == step_current %} aria-current="step"{% elif loop.index < step_current %} class="done"{% endif %}>{{ loop.index }}. {{ stage }}</li>{% endfor %}
    </ol>
    {% endif %}
    {% set show_poster = design_page == "entry" %}
    <section class="section flow-grid {{ "campaign-feature" if show_poster else "checkout-flat" }}{% if design_page == "confirm" %} result-layout{% endif %}" data-step="{{ design_page }}" style="padding-top:12px">
    <div class="panel stack journey-content">
    {% endif %}
      {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
          <div class="stack" style="margin-bottom:10px">
            {% for category, message in messages %}
              <span class="badge warn">{{ message }}{% if category == "confirmation_help" %} If you’ve already paid, <a href="mailto:getmynumberfundraise@gmail.com">email us</a> before trying again.{% endif %}</span>
            {% endfor %}
          </div>
        {% endif %}
      {% endwith %}
      {{ body|safe }}
      {% if journey %}</div>
      {% if show_poster %}<aside class="campaign-poster{% if charity.poster_data %} has-poster{% endif %}" aria-label="{{ charity.name }} campaign poster">{% if charity.poster_data %}<img class="campaign-poster-image" src="{{ campaign_artwork_url(charity.slug, charity.poster_data, 'campaign_poster_asset') }}" alt="{{ charity.name }} campaign poster" decoding="async">{% else %}<span class="tag">{{ "Past campaign" if charity.show_in_past else (charity.campaign_status or "live").replace("_", " ")|title }}</span><strong>{{ charity.name }}</strong>{% endif %}</aside>{% endif %}
      </section></div>{% endif %}
      {% if workspace %}</div></section></div>{% endif %}
    </section>

<footer class="footer">
<div class="shell foot">
<div><a class="wordmark" aria-label="GetMyNumber home" href="{{ url_for('home') }}">Get<span>My</span>Number</a><small>Charity fundraising through prize campaigns</small></div>
<div><a href="{{ url_for('live_campaigns') }}">Live Campaigns</a><a href="{{ url_for('past_campaigns') }}">Past Campaigns</a><a href="{{ url_for('how_it_works') }}">How It Works</a><a href="{{ url_for('faqs') }}">FAQs</a><a href="{{ url_for('contact') }}">Contact Us</a></div>
<div><a href="{{ url_for('partner_login') }}">Partner Log In</a><a href="{{ url_for('terms') }}">Terms and Conditions</a><a href="{{ url_for('privacy') }}">Privacy</a></div>
</div><div class="shell foot-tail">
<div class="footer-copyright"><a href="{{ url_for('admin_charities') }}">© {{ datetime.utcnow().year }} GetMyNumber</a>. All rights reserved.</div>
<a class="footer-email" href="mailto:{{ contact_email }}">{{ contact_email }}</a>
<a class="dmca-badge" href="https://www.dmca.com/Protection/Status.aspx?ID=6025ab3b-b51b-49b6-bfbb-c4640ef3d229" target="_blank" rel="noopener noreferrer" title="DMCA.com Protection Status">
<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAHkAAAAYCAYAAADeUlK2AAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAehSURBVGhD7VoJUJVVFP4AFRSQTQFB9kVjVbFlKtQUylHHJRNSa2pabXVpUcesmZYxM6eS0cgQZ9xwy4UymzHNbZKdVgFRkUUR6CEQj82FzjnwP97LH304OvM7845zh/+ee++55z/fOeee/z6t2tvbHwPQn5qWqdXKyipdywpqWTcrAvlvUjBMy0qSjpcuX74cq2UdtaqbXq+vEJBPFZ8Oy8nN06SekRHhCPDzxaKFCzWpn5aVGjRoEJYsXZogIBcUFoWdyMjSpL7Dh0XDz8cb946I0aR+WlYqJDQEPx04kGCtZSUtut0eC1hAvj121LQUC8iahuf2KGcB+fbYUdNSVAuvcWNHo0+fPqJ4+7V2NLe0gIozVFfXwNfXB+FhQ2Wsrq4eXLDZ2dnhkTFdXzgHDx1BW1sbvL28EBToDycnJ1y7dg2nz5xF0alig0GGDglFQICf9HNy81FT8891xuqu8IodNQoJTyaazC8sKMD61PVo0uuxbPmncHB0NIzX19WhsvIiNm3YgPr6euGzjMlTpyA4OBgNDQ346cf92JqWBg9PD65KVYGrrKxEakpKt+NvvPqarPOkyvblOXPAxY+9vT2OHD6Mb75Oho2NDZZ9trxb2au++LLb8cXvLsSEiRMRO3qUyXtlZ2dj7+4918lUCq9eart5uLsLcMYUGOCPAz8fgn2/fhjk6SlD7gMHIjMrB55kFIXHfGtrazA4w4dFybwrV64Iz8PDXV7yZEGh8KMiw+Hg4CDPDLgayKrWIKafv5+8cFtrK0pLS+Hn19H38vbGkkWLERcfD1c3N3LMajDA/gEB6N27N3zISRe98y5eePFFLH5viYhvJRm2trZ4ODYWUdFRSF23TmSpUXFxMXZs22YYryPZV69eNZnqS7qk7/sBjuRk7Nz0BUNyyR4jRmD+3Hk3lJ285utuZfci/cMjIq5bP3P2bPj6+CJp1SpVnW+YrjlKN2xKw7nSMtCNEyIjIwxCWii6GTB394EEsIfwmcdkZ2eL6KiOuRyhGzdvxZGjxyXy+3dGFzsGA3yJjMQUQKD16qXqc93hLPzSsjKMj38UK1d8Lv0hQ4aYzF+dlCTjO7dvFz5HraubK+a//Zb0V65Ygch7wrBg3jzpP5GQABtrG4yPi5fGDsTEGYD7Lz3/gon8J2fMwH30eac0Hnxj7psCcH5eHmKih2Hc6DHQ6XTiDHbkTIrsP37/vUey6y5dMuydmZGB0MAgLF/2qfBeemUO+vbtq2qrm57JHIWc5phcnJ0MQiovVskzA8yNPbqlpVV4bq6uErlMf/19Ujy55Fwpdu1JR0ZWtvBDgoPkb1FRMaqqqgVgfwK6p+RKe71JAM16+ilZWkagG1NCYiKS1qzGpMmThX3w54MID48wZKqUtd+K8ZV0x3p7Dx4MjlhufOww1dbWSr+sE3Rlj607diArL1caHxFMMSNHyt9NGzbKMVBeXi5O8Nwzz+LChQsG2c3NzWbLTv527XWmYb1/OXRQ+P0oww72GaxqvpuCzKu6IrQrhXNU1tc3CDDOzs5QQP//LpyumDgTsHczMaAcuUzVNTW0tsOJQoIDVZW8EdONUvLc+fPgRed/VmamIaKVNS4uLoiLi5O9v9uxE8lr1hjqDZ6jgCjPlLaZ+th21CPm0LGjR7F/3z5p+Xn5ssSx8whS6hrmcQpnG/SEjGVnnshQXarT1Rr4xvsZTzYLZG9vL1nT2NhostEFKkJcCGAmY5B15PUKuP50JSkv6eODGdOnYtKE8eIYSmqePGkChtE5yMTnuoODfU/sIFER5OePocEhmJmQiPMVFSbrv0lOxicffSy8adMfx/0PPID8/K4r3JmzZsnYiJgYAtdWngs7awZzFOHj4IOl70vbTmc1U0FhR80xLj5OgOVjaXf6XmTTvkGdGaynstenpqouefChB4XP9uaiUI1uCPLImOGYPSsRoSHBsjY37zcTGcbAXuxM3zyB03Zh4SmZO2Z0LKZPm2KovquoEFIiltM0V+3cmpo6UpeSxs0xgrlz0rZsQSkdF5yKFy5ehFry/j27dsvyDz/5GMczTmDLtq3S5wq75OxZc0XDOF1zynamzLF6VRLoBxUp/o6d+BWHjx+TbFd67hzOnD5zy7IDA7syHTvlnwUn8RU5GVPa5i3yXmqkWulwGubPJoWqCED6EQNl5RXgKpuLJU7hDCw/Nzbqpd/Q8C/a6R97VVZOLvRNTeBI5k8IlldWVk6VdREejR8r63iOUlHr9U0ICgrAgAEDzDJCFaX4DEph58+bRq6yODcnB479ncDz+OxaSpX0q6+9LsOhVMm/vWABcujTY8zYRxASEkrGP439BDCnc2Pi4kj3jw4V9O4KNdF78d5qxHtxUcRZ5Xmq4KMpS7Ftvk9Pp4zykcmSk1KvwEQ2O0d3slvbWlFSUmIyXlurk2NqW1qHk6qR5QcKs1zq7pxk+YHi7sTtlrQ2q/C6JcmWRZqxgAVkzUBx5xSxgHznbKsZyXdF4RXo74vEJ2Zoxmh3iyK+dB+xNiWl47//0NVl2GW6vtQi9abbMbo4aSDdTC+NtaisBnWiz73jVgTwTLqVcdWgfgaVyBGbCWj1Kx8tK64R3f4Dv0lq2KzSrDYAAAAASUVORK5CYII=" alt="DMCA.com Protection Status"></a></div></footer>

    {% if not checkout_in_progress %}
    <script src="https://images.dmca.com/Badges/DMCABadgeHelper.min.js"></script>
    {% endif %}
  </div>
   <script>
     (function () {
       const allowCopy = {{ 'true' if allow_copy else 'false' }};
       if (allowCopy) return;

       // Disable right-click
       document.addEventListener('contextmenu', function (e) {
         e.preventDefault();
       });

       // Disable common copy shortcuts (Ctrl/Cmd+C, Ctrl/Cmd+U, Ctrl/Cmd+S)
       document.addEventListener('keydown', function (e) {
         const key = (e.key || '').toLowerCase();
         const isMac = navigator.platform.toUpperCase().indexOf('MAC') >= 0;
         const mod = isMac ? e.metaKey : e.ctrlKey;

         if (mod && (key === 'c' || key === 'u' || key === 's' || key === 'p')) {
           e.preventDefault();
         }
       });

       // Disable copy/cut (still allows your button that uses navigator.clipboard)
       document.addEventListener('copy', function (e) { e.preventDefault(); });
       document.addEventListener('cut', function (e) { e.preventDefault(); });
     })();
   </script>
{% if design_page %}{% raw %}
<script>
(() => {
  const main = document.getElementById("main");
  const artwork = main?.querySelector(".public-art");
  if (!artwork) return;

  const tickets = [...main.querySelectorAll(".art-ticket")].map(element => {
    const css = getComputedStyle(element);
    return {
      element,
      shape: element.querySelector("g"),
      side: parseFloat(css.getPropertyValue("--x")) < 50 ? "left" : "right",
      position: parseFloat(css.getPropertyValue("--page-y")) / 100,
    };
  });
  const sides = ["left", "right"].map(side => tickets
    .filter(ticket => ticket.side === side).sort((a, b) => a.position - b.position));
  const hero = main.querySelector(".ed-hero");
  const spectrum = hero?.querySelector(".spin-spectrum");
  const padding = 5;
  // Use the homepage's content height as the reference for its artwork slots,
  // regardless of how much content an individual public page has.
  const homeSizes = [
    [305, 2216], [375, 2239], [585, 2675], [753, 2870],
    [899, 2121], [1265, 2650], [1425, 2810], [1905, 2839],
  ];

  function homeHeight(width) {
    const upper = homeSizes.findIndex(([w]) => w >= width);
    if (upper === -1) return homeSizes.at(-1)[1];
    if (upper === 0) return homeSizes[0][1];
    const [leftWidth, leftHeight] = homeSizes[upper - 1];
    const [rightWidth, rightHeight] = homeSizes[upper];
    return leftHeight + (rightHeight - leftHeight) * (width - leftWidth) / (rightWidth - leftWidth);
  }

  function protectedRects() {
    const boxes = [];
    const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const parent = node.parentElement;
      if (!node.textContent.trim() || parent.closest("svg, script, style, .public-art, [hidden]")) continue;
      range.selectNodeContents(node);
      for (const box of range.getClientRects()) {
        if (box.width && box.height) boxes.push(box);
      }
    }
    for (const field of main.querySelectorAll("input:not([type=hidden]), select, textarea")) {
      const box = field.getBoundingClientRect();
      if (box.width && box.height) boxes.push(box);
    }
    if (spectrum) {
      const wheel = spectrum.querySelector('circle[r="415"]').getBoundingClientRect();
      boxes.push(wheel);
    }
    return boxes;
  }

  function findSlot(ranges, center, direction) {
    for (const [start, end] of direction > 0 ? ranges : [...ranges].reverse()) {
      if (center > start && center < end) center = direction > 0 ? end : start;
    }
    return center;
  }

  function fitGeometry(side, bounds, protectedBoxes) {
    return side.map(ticket => {
      const shape = ticket.shape.getBoundingClientRect();
      const half = shape.height / 2;
      const ranges = protectedBoxes
        .filter(box => shape.left < box.right + padding && shape.right > box.left - padding)
        .map(box => [box.top - bounds.top - half - padding, box.bottom - bounds.top + half + padding])
        .sort((a, b) => a[0] - b[0])
        .reduce((merged, range) => {
          const last = merged.at(-1);
          if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
          else merged.push(range);
          return merged;
        }, []);
      return {ticket, half, ranges};
    });
  }

  function layoutSide(fitted, height) {

    let bottom = height - padding;
    for (const item of [...fitted].reverse()) {
      item.latest = findSlot(item.ranges, bottom - item.half, -1);
      bottom = item.latest - item.half - padding;
    }
    if (bottom < 0) return null;

    let top = padding;
    for (const item of fitted) {
      const preferred = Math.min(item.latest, Math.max(top + item.half, height * item.ticket.position));
      const later = findSlot(item.ranges, preferred, 1);
      item.center = later <= item.latest ? later : findSlot(item.ranges, preferred, -1);
      top = item.center + item.half + padding;
    }
    return fitted;
  }

  function placeInnerPage(rect, protectedBoxes) {
    const size = rect.width * .242;
    main.style.setProperty("--art-ticket-width", size + "px");
    const referenceHeight = homeHeight(rect.width);
    const maxShift = Math.min(86, size * .72);
    for (const side of sides) {
      let previousBottom = 0;
      for (const ticket of side) ticket.element.style.display = "";
      for (const {ticket, half, ranges} of fitGeometry(side, rect, protectedBoxes)) {
        const preferred = referenceHeight * ticket.position;
        const minimum = previousBottom + half + padding;
        const options = [
          findSlot(ranges, Math.max(preferred, minimum), 1),
          findSlot(ranges, preferred, -1),
        ].filter(center => center >= minimum && center - half < rect.height &&
                          Math.abs(center - preferred) <= maxShift);
        options.sort((a, b) => Math.abs(a - preferred) - Math.abs(b - preferred));
        if (preferred - half >= rect.height || !options.length) {
          ticket.element.style.display = "none";
          continue;
        }
        ticket.element.style.top = options[0] + "px";
        previousBottom = options[0] + half;
      }
    }
  }

  function place() {
    const rect = artwork.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const protectedBoxes = protectedRects();
    if (!hero) {
      placeInnerPage(rect, protectedBoxes);
      main.dataset.artReady = "";
      return;
    }
    const size = Math.min(rect.width * .242, rect.height * .21);
    main.style.setProperty("--art-ticket-width", size + "px");
    const geometry = sides.map(side => fitGeometry(side, rect, protectedBoxes));
    const measure = height => geometry.map(side => layoutSide(side, height));
    let placement = measure(rect.height);
    if (placement.some(side => side === null)) {
      // Some very short pages have copy in both gutters. Extend the bottom
      // only as far as needed to fit the same-sized tickets clear of that copy.
      let min = 0;
      let max = Math.ceil(size * 5 + padding * 12);
      while (min < max) {
        const extra = Math.floor((min + max) / 2);
        if (measure(rect.height + extra).every(Boolean)) max = extra;
        else min = extra + 1;
      }
      // The homepage ends at the content. Keep the ticket layout clear of
      // the copy and let the artwork layer crop anything below that point.
      placement = measure(rect.height + min);
    }
    for (const {ticket, center} of placement.flatMap(side => side || [])) {
      const origin = ticket.element.parentElement === hero ? hero.getBoundingClientRect().top : rect.top;
      ticket.element.style.top = rect.top + center - origin + "px";
    }
    main.dataset.artReady = "";
  }

  let frame;
  function schedule() {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(place);
  }
  const observer = new ResizeObserver(schedule);
  for (const section of main.children) {
    if (section !== artwork && section.getClientRects().length) observer.observe(section);
  }
  place();
  document.fonts?.ready.then(schedule);
})();
</script>{% endraw %}{% endif %}</body></html>
"""

def build_ticks_block(items, wrap_card=True):
    """
    Shared UI partial: ticked lines stacked vertically.
    items: list[str] of HTML strings (already escaped/controlled).
    """
    lines_html = "\n".join(
        f"""
        <div style="display:flex;align-items:flex-start;gap:8px">
          <span class="tick" style="flex:0 0 26px;gap:0;line-height:1" aria-hidden="true">&#10003;</span>
          <span>{item}</span>
        </div>
        """.strip()
        for item in items
    )

    inner = f"""
    <div class="muted" style="display:flex;flex-direction:column;gap:8px;line-height:1.45;text-align:left">
      {lines_html}
    </div>
    """.strip()

    if not wrap_card:
        return inner

    return f"""
    <div class="card" style="margin-top:14px">
      {inner}
    </div>
    """.strip()

CAMPAIGN_JOURNEY_ENDPOINTS = {
    "charity_page", "skill_gate", "authorise_hold", "hold_success", "success",
    "automatic_confirmation", "confirm_payment", "no_donation_done",
    "continue_without_donating", "donation_success", "ticket_order_return", "ticket_order_finish",
    "embedded_payment",
}

CAMPAIGN_IDENTITY = """
    <div class="campaign-identity{% if campaign_home %} campaign-identity-main{% endif %}">
      {% if journey_logo %}
        <img src="{{ journey_logo }}" alt="">
      {% endif %}
      {% if campaign_home %}
        <h1 class="campaign-name">{{ charity.name }}</h1>
      {% else %}
        <p class="campaign-name">{{ charity.name }}</p>
      {% endif %}
    </div>
"""


def render(body, **ctx):
    path = request.path or ""
    allow_copy = path.startswith("/admin") or path.startswith("/partner")
    ctx.setdefault("allow_copy", allow_copy or path in ("/contact", "/past-campaigns"))
    ctx.setdefault("contact_email", CONTACT_EMAIL)
    ctx["checkout_in_progress"] = "checkout_attempt" in g

    # Layout mode:
    # - wide: homepage + admin/partner pages
    # - narrow: public flow pages like /<slug>, /<slug>/authorise, /<slug>/reveal, etc
    layout_mode = "layout-wide"
    if not (path in ("/", "/past-campaigns", "/terms", "/privacy") or path.startswith("/admin") or path.startswith("/partner")):
        layout_mode = "layout-narrow"
    ctx.setdefault("layout_mode", layout_mode)

    ctx.setdefault("SITE_LOGO_DATA_URI", SITE_LOGO_DATA_URI)

    ctx.setdefault("HOLD_AMOUNT_PENCE", HOLD_AMOUNT_PENCE)
    charity = ctx.get("charity")
    if charity is not None and (ctx.get("demo_screen") or request.endpoint in CAMPAIGN_JOURNEY_ENDPOINTS):
        ctx["campaign_home"] = ctx.get("demo_screen") == "entry" or request.endpoint == "charity_page"
        ctx["journey_logo"] = charity.logo_data or (
            KEHILLA_LOGO_DATA_URI if charity.slug == "thekehilla" else None
        )
        if ctx["campaign_home"]:
            body = body.replace("{{ campaign_identity }}", CAMPAIGN_IDENTITY)
        else:
            body = CAMPAIGN_IDENTITY + body
    inner = render_template_string(body, request=request, datetime=datetime, **ctx)
    return render_template_string(LAYOUT, body=inner, request=request, datetime=datetime, **ctx)

# ====== HELPERS ===============================================================

def get_charity_or_404(slug: str) -> Charity:
    c = Charity.query.filter_by(slug=slug.lower().strip()).first()
    if not c: abort(404)

    try:
        apply_scheduled_status_updates(c)
        db.session.commit()
    except Exception:
        db.session.rollback()

    return c

def clean_campaign_terms(raw):
    return bleach.clean(
        raw,
        tags={"p", "br", "div", "span", "b", "strong", "i", "em", "u", "ul", "ol", "li",
              "h3", "h4", "blockquote", "font"},
        attributes={
            "font": ["face", "size"], "span": ["style"], "p": ["style", "align"],
            "div": ["style", "align"], "ol": ["start", "type"], "li": ["value", "style"],
            "h3": ["style", "align"], "h4": ["style", "align"],
        },
        css_sanitizer=CSSSanitizer(allowed_css_properties={"font-family", "font-size", "text-align"}),
        strip=True,
    ).strip()


def available_numbers(c: Charity):
    taken = {n for (n,) in db.session.query(Entry.number).filter(Entry.charity_id == c.id).all()}
    return [i for i in range(1, c.max_number + 1) if i not in taken]

@app.template_filter("safe_loads_json")
def safe_loads_json(s):
    try:
        return json.loads(s or "[]") or []
    except Exception:
        return []

def assign_number(c: Charity):
    avail = available_numbers(c)
    return random.choice(avail) if avail else None

def _parse_skill_answers(raw: str):
    """
    Accepts either:
      - newline separated answers
      - OR JSON array string
    Returns: clean list[str]
    """
    if not raw:
        return []
    raw = raw.strip()
    if not raw:
        return []
    # Try JSON first
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            out = []
            for x in data:
                s = (str(x) if x is not None else "").strip()
                if s:
                    out.append(s)
            # de-dupe preserving order
            seen = set()
            dedup = []
            for s in out:
                if s.lower() in seen:
                    continue
                seen.add(s.lower())
                dedup.append(s)
            return dedup
    except Exception:
        pass

    # Fallback: newline list
    lines = []
    for line in raw.splitlines():
        s = line.strip()
        if s:
            lines.append(s)

    # de-dupe preserving order (case-insensitive)
    seen = set()
    dedup = []
    for s in lines:
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        dedup.append(s)
    return dedup

def _parse_prizes(raw: str):
    """
    Accepts either:
      - newline separated prizes
      - OR JSON array string
    Returns: clean list[str]
    """
    if not raw:
        return []
    raw = raw.strip()
    if not raw:
        return []

    # Try JSON first
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            out = []
            for x in data:
                s = (str(x) if x is not None else "").strip()
                if s:
                    out.append(s)
            # de-dupe preserving order (case-insensitive)
            seen = set()
            dedup = []
            for s in out:
                key = s.lower()
                if key in seen:
                    continue
                seen.add(key)
                dedup.append(s)
            return dedup[:20]
    except Exception:
        pass

    # Fallback: newline list
    lines = [ln.strip() for ln in raw.splitlines()]
    out = [ln for ln in lines if ln]
    seen = set()
    dedup = []
    for s in out:
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        dedup.append(s)
    return dedup[:20]

def get_connect_status(acct_id):
    """
    Returns a dict like:
      {"ok": True, "charges_enabled": True, "payouts_enabled": True, "due": [...]}
    """
    if not acct_id or not acct_id.startswith("acct_"):
        return {"ok": False}

    try:
        a = stripe.Account.retrieve(acct_id)
        req = getattr(a, "requirements", None)
        due = getattr(req, "currently_due", None) or []
        return {
            "ok": True,
            "charges_enabled": bool(getattr(a, "charges_enabled", False)),
            "payouts_enabled": bool(getattr(a, "payouts_enabled", False)),
            "due": due,
        }
    except Exception as e:
        app.logger.error(f"Connect status fetch failed for {acct_id}: {e}")
        return {"ok": False}

def apply_scheduled_status_updates(c: Charity):
    now = datetime.now(ZoneInfo("Europe/London")).replace(tzinfo=None)

    # Auto go live
    if getattr(c, "auto_live_enabled", False) and getattr(c, "auto_live_at", None):
        if now >= c.auto_live_at:
            acct = (getattr(c, "stripe_account_id", None) or "").strip()

            if not acct.startswith("acct_"):
                app.logger.error(f"Auto-live blocked for {c.slug}: no Stripe connected account.")
                c.auto_live_enabled = False
            else:
                c.campaign_status = "live"
                c.is_live = True
                c.is_sold_out = False
                c.is_coming_soon = False
                c.auto_live_enabled = False

    # Auto end
    if getattr(c, "auto_end_enabled", False) and getattr(c, "auto_end_at", None):
        if now >= c.auto_end_at:
            c.campaign_status = "inactive"
            c.is_live = False
            c.is_sold_out = False
            c.is_coming_soon = False
            c.auto_end_enabled = False

def _choose_skill_options(all_answers, correct_answer, display_count=4):
    """
    Returns a list of options containing correct_answer plus random distractors.
    Ensures correct_answer is included (if possible).
    """
    display_count = max(2, int(display_count or 4))
    all_answers = list(all_answers or [])
    correct_answer = (correct_answer or "").strip()

    # If correct isn't in the pool, still treat it as correct and include it
    pool = [a for a in all_answers if a.strip()]
    pool_lower = {a.lower() for a in pool}

    opts = []
    if correct_answer:
        opts.append(correct_answer)

    # add distractors (excluding correct by case-insensitive match)
    distractors = [a for a in pool if a.lower() != correct_answer.lower()]
    random.shuffle(distractors)

    for a in distractors:
        if len(opts) >= display_count:
            break
        opts.append(a)

    # shuffle final options
    random.shuffle(opts)
    return opts

def next_payment_ref(charity_id: int) -> int:
    max_ref = db.session.query(db.func.max(Entry.payment_ref)).filter_by(charity_id=charity_id).scalar()
    return int(max_ref or 0) + 1

def campaign_draw_deadline(charity):
    if not charity.draw_at:
        return None
    deadline = charity.draw_at
    return deadline if deadline.tzinfo else deadline.replace(tzinfo=ZoneInfo("Europe/London"))


def campaign_draw_ended(deadline):
    return deadline is not None and datetime.now(deadline.tzinfo) >= deadline


def refresh_campaign_status(c: Charity) -> None:
    """
    Automatically set campaign_status='sold_out' once all tickets are taken.
    Do NOT auto-change is_live; that remains a manual toggle.
    """
    try:
        remaining = len(available_numbers(c))
        if (remaining <= 0 and getattr(c, "campaign_status", "live") != "sold_out"
                and not Entry.query.filter_by(charity_id=c.id, paid=False)
                .filter(Entry.ticket_order_token.is_not(None)).first()):
            c.campaign_status = "sold_out"
            db.session.commit()
    except Exception:
        db.session.rollback()

def partner_guard(slug):
    if not session.get("partner_ok"): return None
    if session.get("partner_slug") != slug: return None
    c = Charity.query.filter_by(slug=slug).first()
    if not c or session.get("partner_charity_id") != c.id: return None
    return c

def build_tickbox(title: str, lines_html: list[str]) -> Markup:
    """
    Shared tick-box UI used across authorise / hold-success / confirm-payment.
    lines_html should contain HTML strings (already escaped or using entities like &pound;).
    """
    items = "\n".join(
        f'<div style="display:flex;align-items:flex-start;gap:10px;margin-top:8px;">'
        f'  <span class="tick">&#10003;</span>'
        f'  <div class="muted" style="margin:0;line-height:1.45;">{line}</div>'
        f'</div>'
        for line in lines_html
    )

    html = f"""
    <div class="hold-ok" style="align-items:flex-start;">
      <div style="text-align:left;">
        <div><strong>{title}</strong></div>
        {items}
      </div>
    </div>
    """
    return Markup(html)

MAX_STRIPE_AMOUNT_PENCE = 99_999_999


def ticket_order_mode(charity):
    if charity.fixed_price_enabled:
        return "fixed"
    return "auto" if charity.auto_capture_enabled else "manual"


def ticket_order_unit_pence(charity):
    return (charity.fixed_ticket_price_pence or 0) if charity.fixed_price_enabled else compute_hold_amount_pence(charity)


def ticket_quantity_limit(charity, remaining):
    unit_pence = ticket_order_unit_pence(charity)
    payment_limit = MAX_STRIPE_AMOUNT_PENCE // unit_pence if unit_pence > 0 else 1
    return min(charity.max_tickets_per_order, remaining, payment_limit)


def compute_hold_amount_pence(charity) -> int:
    """
    Ensure the Stripe authorisation is always at least the maximum possible ticket value
    (max_number pounds), so capture never exceeds the authorised amount.
    """
    min_hold = int(getattr(charity, "max_number", 0) or 0) * 100
    configured = int(getattr(charity, "hold_amount_pence", 0) or 0)
    return max(min_hold, configured if configured > 0 else 0)

# ====== PUBLIC ================================================================

HOW_IT_WORKS = """
    <div class="hero" style="text-align:center;align-items:center;">
      <{{ heading_tag }} class="section-title" id="how-it-works" tabindex="-1">How Get My Number Works</{{ heading_tag }}>
      <p class="muted section-subtitle homepage-copy">
        Choose a charity campaign and follow the steps below
      </p>
    </div>

    <div class="steps-grid">
      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">👤</div>
          <div>
            <div class="step-label">Step 1</div>
            <div class="step-title">Enter your details</div>
          </div>
        </div>
        <div class="step-body">
          Open the campaign you want to support and enter your name, email address and phone number.
        </div>
      </div>

      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">🧠</div>
          <div>
            <div class="step-label">Step 2</div>
            <div class="step-title">Answer a question if asked</div>
          </div>
        </div>
        <div class="step-body">
          Some campaigns ask one or more multiple-choice questions. If you’re asked, answer them correctly to continue.
        </div>
      </div>

      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">💳</div>
          <div>
            <div class="step-label">Step 3</div>
            <div class="step-title">Review your entry options</div>
          </div>
        </div>
        <div class="step-body">
          Before you continue, we’ll show you the total ticket price or the amount that will be temporarily held on your card. Some campaigns also offer free postal entry. You’ll see that option here if it’s available.
        </div>
      </div>

      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">🏷️</div>
          <div>
            <div class="step-label">Step 4</div>
            <div class="step-title">Continue to Checkout</div>
          </div>
        </div>
        <div class="step-body">
          For fixed-price campaigns, you pay the total for the tickets you’ve selected at GetMyNumber checkout. For variable-price campaigns, GetMyNumber places a temporary hold for the amount shown. If you’ve selected more than one ticket, the hold covers all of them.
        </div>
      </div>

      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">✅</div>
          <div>
            <div class="step-label">Step 5</div>
            <div class="step-title">Get your number(s)</div>
          </div>
        </div>
        <div class="step-body">
          Press <strong>Get My Number</strong> to reveal your randomly assigned number(s). In a match-your-number campaign, number 27 means a £27 donation.
        </div>
      </div>

      <div class="step-card">
        <div class="step-header">
          <div class="step-icon">💷</div>
          <div>
            <div class="step-label">Step 6</div>
            <div class="step-title">See your confirmation</div>
          </div>
        </div>
        <div class="step-body">
          Your confirmation shows your ticket numbers and how much you paid or donated. If a temporary hold was used, GetMyNumber releases the unused amount. Your bank may take time to update the pending amount.
        </div>
      </div>
    </div>
    <p class="homepage-copy payment-note">
      <span class="payment-note-lock" aria-hidden="true"></span>
      Stripe securely processes all Card Payments. GetMyNumber does not store card details
    </p>
"""


def campaign_description(charity, *, homepage=False):
    raw = charity.tile_about if homepage else charity.page_about
    if not raw:
        return ""
    cleaned = bleach.clean(raw, tags={"p", "br", "div", "span", "b", "strong",
                                      "i", "em", "u", "ul", "ol", "li", "h3", "h4"}, strip=True)
    if bleach.clean(cleaned, tags=set(), strip=True).replace("&nbsp;", "").strip():
        return cleaned
    return ""


def fixed_ticket_price_label(charity):
    if not charity.fixed_price_enabled or (charity.fixed_ticket_price_pence or 0) < 100:
        return None
    return "£" + format_pounds(charity.fixed_ticket_price_pence).removesuffix(".00")


def campaign_progress_fill(charity, status, actual_pct):
    if charity.hide_ticket_sales:
        return 25
    return 100 if status == "sold_out" else actual_pct


def campaign_tiles(charities):
    for charity in charities:
        total = int(charity.max_number or 0)
        remaining = len(available_numbers(charity)) if total > 0 else 0
        status = (charity.campaign_status or "live").strip()
        if status == "sold_out" or charity.is_sold_out or (total > 0 and not remaining):
            status = "sold_out"
        elif charity.show_in_past or campaign_draw_ended(campaign_draw_deadline(charity)):
            status = "ended"
        elif charity.is_coming_soon:
            status = "coming_soon"

        yield {
            "slug": charity.slug,
            "name": charity.name,
            "img": charity.logo_data,
            "poster": charity.poster_data,
            "about": campaign_description(charity, homepage=True),
            "prizes": _parse_prizes(charity.prizes_json or ""),
            "fixed_ticket_price": fixed_ticket_price_label(charity),
            "winner_name": charity.winner_name,
            "pct": campaign_progress_fill(
                charity, status, round((total - remaining) * 100 / total) if total > 0 else 0
            ),
            "hide_ticket_sales": charity.hide_ticket_sales,
            "status": status,
        }


CAMPAIGN_TILE = """
    {% macro render_campaign_tile(t, archive=False) %}
      <article class="cause-tile">
        <div class="cause-img">
          {% if t.img %}
            <img src="{{ t.img }}" alt="">
          {% else %}
            <span aria-hidden="true">🤍</span>
          {% endif %}
        </div>
        <h3 class="cause-name">{{ t.name }}</h3>

        <div class="cause-prizes">
          {% if t.prizes %}
            <strong>{{ "Prize" if t.prizes|length == 1 else "Prizes" }}:</strong>
            {{ t.prizes[:2] | join(" • ") }}{% if t.prizes|length > 2 %} • …{% endif %}
          {% endif %}
        </div>

        {% if t.poster %}
          <div class="cause-poster">
            <img src="{{ t.poster }}" alt="{{ t.name }} poster">
          </div>
        {% endif %}

        <div class="cause-about">
          {{ t.about|safe }}
          {% if t.winner_name %}<p class="campaign-winner"><strong>Winner:</strong> {{ t.winner_name }}</p>{% endif %}
        </div>

        <div class="tile-progress">
          <div class="muted">Tickets Sold</div>
          <div class="progress-track"{% if t.hide_ticket_sales %} aria-hidden="true"{% endif %}>
            <div class="progress-fill" style="width: {{ t.pct }}%;"></div>
          </div>
        </div>

        <div class="tile-cta">
          {% if t.fixed_ticket_price %}
            <p class="fixed-ticket-price"><strong>{{ t.fixed_ticket_price }}</strong> per ticket · Fixed price</p>
          {% endif %}
          {% if archive %}
            <a class="btn" href="{{ url_for('charity_page', slug=t.slug) }}">View Past Campaign</a>
          {% elif t.status == "live" %}
            <a class="btn" href="{{ url_for('charity_page', slug=t.slug) }}">View campaign</a>
          {% else %}
            <a class="btn" href="{{ url_for('charity_page', slug=t.slug) }}">{{ t.status.replace('_', ' ')|title }}</a>
          {% endif %}
        </div>
      </article>
    {% endmacro %}
"""


@app.get("/campaigns/live/choices")
def live_campaign_choices():
    charities = (
        Charity.query.filter_by(show_in_past=False, campaign_status="live")
        .order_by(Charity.home_rank.asc(), Charity.name.asc())
        .all()
    )
    choices = []
    for charity in charities:
        if (charity.is_sold_out or charity.is_coming_soon
                or campaign_draw_ended(campaign_draw_deadline(charity))
                or not available_numbers(charity)
                or (charity.slug == "checkout-qa" and staging_checkout_qa_enabled())):
            continue
        choices.append({
            "name": charity.name,
            "url": url_for("charity_page", slug=charity.slug),
            "logo": url_for("campaign_receipt_logo", slug=charity.slug)
            if receipt_logo_source(charity) else None,
        })
    return jsonify(choices)


@app.route("/")
def home():
    charities = Charity.query.order_by(Charity.home_rank.asc(), Charity.name.asc()).all()
    tiles_current = list(campaign_tiles(
        c for c in charities if not c.show_in_past
        and not (c.slug == "checkout-qa" and staging_checkout_qa_enabled())
    ))
    tiles_past = list(campaign_tiles(c for c in charities if c.show_in_past))

    body = """
{% macro showcase(t, past=False) %}
<article class="tile archive-tile"><div class="tile-art">
{% if t.poster %}<img src="{{ campaign_artwork_url(t.slug, t.poster, 'campaign_poster_asset') }}" alt="{{ t.name }} campaign poster" loading="lazy" decoding="async">
{% elif t.img %}<img src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="{{ t.name }} logo" loading="lazy" decoding="async">
{% else %}<b aria-hidden="true">{{ t.name.split()[:2]|map("first")|join("")|upper }}</b>{% endif %}
</div><div class="tile-body"><div><span class="tag">{{ "Past Campaign" if past else t.status.replace("_", " ")|title }}</span></div>
<h3 class="campaign-tile-title">{% if t.img %}<img class="campaign-tile-logo" src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="" width="30" height="30" loading="lazy">{% endif %}<span>{{ t.name }}</span></h3>
{% if t.prizes %}<p class="prize"><span>{{ "Prize" if t.prizes|length == 1 else "Prizes" }}</span> · {{ t.prizes|join(" • ") }}</p>{% endif %}
<div class="muted tile-description">{{ t.about|safe }}</div>
<a class="btn small tile-action{{ ' alt' if past else '' }}" href="{{ url_for('charity_page', slug=t.slug) }}">{{ "View Past Campaign" if past else "View Campaign" }}</a></div></article>
{% endmacro %}
{% set upcoming = tiles_current|selectattr("status","equalto","coming_soon")|list %}
{% set available = tiles_current|selectattr("status","equalto","live")|list %}
<section class="ed-hero"><div class="hero-art" aria-hidden="true"><svg class="spin-spectrum" viewBox="-510 -420 1020 840"><defs><radialGradient id="spectrum-glow"><stop offset=".12" stop-color="#dbe8e9" stop-opacity=".794"/><stop offset="1" stop-color="#dbe8e9" stop-opacity="0"/></radialGradient></defs><ellipse rx="510" ry="410" fill="url(#spectrum-glow)"/><g opacity="0.215" transform="rotate(-4.584)"><path fill="#033744" d="M415.000 0.000A415 415 0 0 1 411.164 56.299L312.484 42.787A315.4 315.4 0 0 0 315.400 0.000Z"/><path fill="#83aca6" d="M409.891 64.920A415 415 0 0 1 397.294 119.926L301.944 91.144A315.4 315.4 0 0 0 311.517 49.339Z"/><path fill="#397080" d="M394.688 128.242A415 415 0 0 1 373.642 180.600L283.968 137.256A315.4 315.4 0 0 0 299.963 97.464Z"/><path fill="#b6cfca" d="M369.768 188.406A415 415 0 0 1 340.790 236.827L259.001 179.989A315.4 315.4 0 0 0 281.023 143.189Z"/><path fill="#de624a" d="M335.742 243.931A415 415 0 0 1 299.547 287.223L227.655 218.289A315.4 315.4 0 0 0 255.164 185.387Z"/><path fill="#bcdbd7" d="M293.449 293.449A415 415 0 0 1 250.927 330.546L190.705 251.215A315.4 315.4 0 0 0 223.021 223.021Z"/><path fill="#033744" d="M243.931 335.742A415 415 0 0 1 196.129 365.730L149.058 277.955A315.4 315.4 0 0 0 185.387 255.164Z"/><path fill="#b9d3cf" d="M188.406 369.768A415 415 0 0 1 136.502 391.909L103.741 297.850A315.4 315.4 0 0 0 143.189 281.023Z"/><path fill="#033744" d="M128.242 394.688A415 415 0 0 1 73.513 408.437L55.870 310.412A315.4 315.4 0 0 0 97.464 299.963Z"/><path fill="#83aca6" d="M64.920 409.891A415 415 0 0 1 8.714 414.908L6.623 315.330A315.4 315.4 0 0 0 49.339 311.517Z"/><path fill="#397080" d="M0.000 415.000A415 415 0 0 1 -56.299 411.164L-42.787 312.484A315.4 315.4 0 0 0 0.000 315.400Z"/><path fill="#b6cfca" d="M-64.920 409.891A415 415 0 0 1 -119.926 397.294L-91.144 301.944A315.4 315.4 0 0 0 -49.339 311.517Z"/><path fill="#de624a" d="M-128.242 394.688A415 415 0 0 1 -180.600 373.642L-137.256 283.968A315.4 315.4 0 0 0 -97.464 299.963Z"/><path fill="#bcdbd7" d="M-188.406 369.768A415 415 0 0 1 -236.827 340.790L-179.989 259.001A315.4 315.4 0 0 0 -143.189 281.023Z"/><path fill="#033744" d="M-243.931 335.742A415 415 0 0 1 -287.223 299.547L-218.289 227.655A315.4 315.4 0 0 0 -185.387 255.164Z"/><path fill="#b9d3cf" d="M-293.449 293.449A415 415 0 0 1 -330.546 250.927L-251.215 190.705A315.4 315.4 0 0 0 -223.021 223.021Z"/><path fill="#033744" d="M-335.742 243.931A415 415 0 0 1 -365.730 196.129L-277.955 149.058A315.4 315.4 0 0 0 -255.164 185.387Z"/><path fill="#83aca6" d="M-369.768 188.406A415 415 0 0 1 -391.909 136.502L-297.850 103.741A315.4 315.4 0 0 0 -281.023 143.189Z"/><path fill="#397080" d="M-394.688 128.242A415 415 0 0 1 -408.437 73.513L-310.412 55.870A315.4 315.4 0 0 0 -299.963 97.464Z"/><path fill="#b6cfca" d="M-409.891 64.920A415 415 0 0 1 -414.908 8.714L-315.330 6.623A315.4 315.4 0 0 0 -311.517 49.339Z"/><path fill="#de624a" d="M-415.000 0.000A415 415 0 0 1 -411.164 -56.299L-312.484 -42.787A315.4 315.4 0 0 0 -315.400 0.000Z"/><path fill="#bcdbd7" d="M-409.891 -64.920A415 415 0 0 1 -397.294 -119.926L-301.944 -91.144A315.4 315.4 0 0 0 -311.517 -49.339Z"/><path fill="#033744" d="M-394.688 -128.242A415 415 0 0 1 -373.642 -180.600L-283.968 -137.256A315.4 315.4 0 0 0 -299.963 -97.464Z"/><path fill="#b9d3cf" d="M-369.768 -188.406A415 415 0 0 1 -340.790 -236.827L-259.001 -179.989A315.4 315.4 0 0 0 -281.023 -143.189Z"/><path fill="#033744" d="M-335.742 -243.931A415 415 0 0 1 -299.547 -287.223L-227.655 -218.289A315.4 315.4 0 0 0 -255.164 -185.387Z"/><path fill="#83aca6" d="M-293.449 -293.449A415 415 0 0 1 -250.927 -330.546L-190.705 -251.215A315.4 315.4 0 0 0 -223.021 -223.021Z"/><path fill="#397080" d="M-243.931 -335.742A415 415 0 0 1 -196.129 -365.730L-149.058 -277.955A315.4 315.4 0 0 0 -185.387 -255.164Z"/><path fill="#b6cfca" d="M-188.406 -369.768A415 415 0 0 1 -136.502 -391.909L-103.741 -297.850A315.4 315.4 0 0 0 -143.189 -281.023Z"/><path fill="#de624a" d="M-128.242 -394.688A415 415 0 0 1 -73.513 -408.437L-55.870 -310.412A315.4 315.4 0 0 0 -97.464 -299.963Z"/><path fill="#bcdbd7" d="M-64.920 -409.891A415 415 0 0 1 -8.714 -414.908L-6.623 -315.330A315.4 315.4 0 0 0 -49.339 -311.517Z"/><path fill="#033744" d="M-0.000 -415.000A415 415 0 0 1 56.299 -411.164L42.787 -312.484A315.4 315.4 0 0 0 -0.000 -315.400Z"/><path fill="#b9d3cf" d="M64.920 -409.891A415 415 0 0 1 119.926 -397.294L91.144 -301.944A315.4 315.4 0 0 0 49.339 -311.517Z"/><path fill="#033744" d="M128.242 -394.688A415 415 0 0 1 180.600 -373.642L137.256 -283.968A315.4 315.4 0 0 0 97.464 -299.963Z"/><path fill="#83aca6" d="M188.406 -369.768A415 415 0 0 1 236.827 -340.790L179.989 -259.001A315.4 315.4 0 0 0 143.189 -281.023Z"/><path fill="#397080" d="M243.931 -335.742A415 415 0 0 1 287.223 -299.547L218.289 -227.655A315.4 315.4 0 0 0 185.387 -255.164Z"/><path fill="#b6cfca" d="M293.449 -293.449A415 415 0 0 1 330.546 -250.927L251.215 -190.705A315.4 315.4 0 0 0 223.021 -223.021Z"/><path fill="#de624a" d="M335.742 -243.931A415 415 0 0 1 365.730 -196.129L277.955 -149.058A315.4 315.4 0 0 0 255.164 -185.387Z"/><path fill="#bcdbd7" d="M369.768 -188.406A415 415 0 0 1 391.909 -136.502L297.850 -103.741A315.4 315.4 0 0 0 281.023 -143.189Z"/><path fill="#033744" d="M394.688 -128.242A415 415 0 0 1 408.437 -73.513L310.412 -55.870A315.4 315.4 0 0 0 299.963 -97.464Z"/><path fill="#b9d3cf" d="M409.891 -64.920A415 415 0 0 1 414.908 -8.714L315.330 -6.623A315.4 315.4 0 0 0 311.517 -49.339Z"/></g><g opacity="0.185" transform="rotate(-4.584)"><path fill="#033744" d="M308.106 0.000A308.106 308.106 0 0 1 305.258 41.798L204.523 28.004A206.431 206.431 0 0 0 206.431 0.000Z"/><path fill="#de624a" d="M304.313 48.198A308.106 308.106 0 0 1 294.961 89.036L197.624 59.654A206.431 206.431 0 0 0 203.889 32.293Z"/><path fill="#9fbeb9" d="M293.026 95.210A308.106 308.106 0 0 1 277.401 134.082L185.859 89.835A206.431 206.431 0 0 0 196.328 63.791Z"/><path fill="#033744" d="M274.524 139.877A308.106 308.106 0 0 1 253.011 175.826L169.517 117.803A206.431 206.431 0 0 0 183.931 93.718Z"/><path fill="#de624a" d="M249.263 181.100A308.106 308.106 0 0 1 222.391 213.241L149.002 142.871A206.431 206.431 0 0 0 167.006 121.337Z"/><path fill="#9fbeb9" d="M217.864 217.864A308.106 308.106 0 0 1 186.294 245.405L124.817 164.421A206.431 206.431 0 0 0 145.969 145.969Z"/><path fill="#033744" d="M181.100 249.263A308.106 308.106 0 0 1 145.611 271.527L97.559 181.923A206.431 206.431 0 0 0 121.337 167.006Z"/><path fill="#de624a" d="M139.877 274.524A308.106 308.106 0 0 1 101.342 290.962L67.899 194.945A206.431 206.431 0 0 0 93.718 183.931Z"/><path fill="#9fbeb9" d="M95.210 293.026A308.106 308.106 0 0 1 54.578 303.234L36.567 203.166A206.431 206.431 0 0 0 63.791 196.328Z"/><path fill="#033744" d="M48.198 304.313A308.106 308.106 0 0 1 6.470 308.038L4.335 206.385A206.431 206.431 0 0 0 32.293 203.889Z"/><path fill="#de624a" d="M0.000 308.106A308.106 308.106 0 0 1 -41.798 305.258L-28.004 204.523A206.431 206.431 0 0 0 0.000 206.431Z"/><path fill="#9fbeb9" d="M-48.198 304.313A308.106 308.106 0 0 1 -89.036 294.961L-59.654 197.624A206.431 206.431 0 0 0 -32.293 203.889Z"/><path fill="#033744" d="M-95.210 293.026A308.106 308.106 0 0 1 -134.082 277.401L-89.835 185.859A206.431 206.431 0 0 0 -63.791 196.328Z"/><path fill="#de624a" d="M-139.877 274.524A308.106 308.106 0 0 1 -175.826 253.011L-117.803 169.517A206.431 206.431 0 0 0 -93.718 183.931Z"/><path fill="#9fbeb9" d="M-181.100 249.263A308.106 308.106 0 0 1 -213.241 222.391L-142.871 149.002A206.431 206.431 0 0 0 -121.337 167.006Z"/><path fill="#033744" d="M-217.864 217.864A308.106 308.106 0 0 1 -245.405 186.294L-164.421 124.817A206.431 206.431 0 0 0 -145.969 145.969Z"/><path fill="#de624a" d="M-249.263 181.100A308.106 308.106 0 0 1 -271.527 145.611L-181.923 97.559A206.431 206.431 0 0 0 -167.006 121.337Z"/><path fill="#9fbeb9" d="M-274.524 139.877A308.106 308.106 0 0 1 -290.962 101.342L-194.945 67.899A206.431 206.431 0 0 0 -183.931 93.718Z"/><path fill="#033744" d="M-293.026 95.210A308.106 308.106 0 0 1 -303.234 54.578L-203.166 36.567A206.431 206.431 0 0 0 -196.328 63.791Z"/><path fill="#de624a" d="M-304.313 48.198A308.106 308.106 0 0 1 -308.038 6.470L-206.385 4.335A206.431 206.431 0 0 0 -203.889 32.293Z"/><path fill="#9fbeb9" d="M-308.106 0.000A308.106 308.106 0 0 1 -305.258 -41.798L-204.523 -28.004A206.431 206.431 0 0 0 -206.431 0.000Z"/><path fill="#033744" d="M-304.313 -48.198A308.106 308.106 0 0 1 -294.961 -89.036L-197.624 -59.654A206.431 206.431 0 0 0 -203.889 -32.293Z"/><path fill="#de624a" d="M-293.026 -95.210A308.106 308.106 0 0 1 -277.401 -134.082L-185.859 -89.835A206.431 206.431 0 0 0 -196.328 -63.791Z"/><path fill="#9fbeb9" d="M-274.524 -139.877A308.106 308.106 0 0 1 -253.011 -175.826L-169.517 -117.803A206.431 206.431 0 0 0 -183.931 -93.718Z"/><path fill="#033744" d="M-249.263 -181.100A308.106 308.106 0 0 1 -222.391 -213.241L-149.002 -142.871A206.431 206.431 0 0 0 -167.006 -121.337Z"/><path fill="#de624a" d="M-217.864 -217.864A308.106 308.106 0 0 1 -186.294 -245.405L-124.817 -164.421A206.431 206.431 0 0 0 -145.969 -145.969Z"/><path fill="#9fbeb9" d="M-181.100 -249.263A308.106 308.106 0 0 1 -145.611 -271.527L-97.559 -181.923A206.431 206.431 0 0 0 -121.337 -167.006Z"/><path fill="#033744" d="M-139.877 -274.524A308.106 308.106 0 0 1 -101.342 -290.962L-67.899 -194.945A206.431 206.431 0 0 0 -93.718 -183.931Z"/><path fill="#de624a" d="M-95.210 -293.026A308.106 308.106 0 0 1 -54.578 -303.234L-36.567 -203.166A206.431 206.431 0 0 0 -63.791 -196.328Z"/><path fill="#9fbeb9" d="M-48.198 -304.313A308.106 308.106 0 0 1 -6.470 -308.038L-4.335 -206.385A206.431 206.431 0 0 0 -32.293 -203.889Z"/><path fill="#033744" d="M-0.000 -308.106A308.106 308.106 0 0 1 41.798 -305.258L28.004 -204.523A206.431 206.431 0 0 0 -0.000 -206.431Z"/><path fill="#de624a" d="M48.198 -304.313A308.106 308.106 0 0 1 89.036 -294.961L59.654 -197.624A206.431 206.431 0 0 0 32.293 -203.889Z"/><path fill="#9fbeb9" d="M95.210 -293.026A308.106 308.106 0 0 1 134.082 -277.401L89.835 -185.859A206.431 206.431 0 0 0 63.791 -196.328Z"/><path fill="#033744" d="M139.877 -274.524A308.106 308.106 0 0 1 175.826 -253.011L117.803 -169.517A206.431 206.431 0 0 0 93.718 -183.931Z"/><path fill="#de624a" d="M181.100 -249.263A308.106 308.106 0 0 1 213.241 -222.391L142.871 -149.002A206.431 206.431 0 0 0 121.337 -167.006Z"/><path fill="#9fbeb9" d="M217.864 -217.864A308.106 308.106 0 0 1 245.405 -186.294L164.421 -124.817A206.431 206.431 0 0 0 145.969 -145.969Z"/><path fill="#033744" d="M249.263 -181.100A308.106 308.106 0 0 1 271.527 -145.611L181.923 -97.559A206.431 206.431 0 0 0 167.006 -121.337Z"/><path fill="#de624a" d="M274.524 -139.877A308.106 308.106 0 0 1 290.962 -101.342L194.945 -67.899A206.431 206.431 0 0 0 183.931 -93.718Z"/><path fill="#9fbeb9" d="M293.026 -95.210A308.106 308.106 0 0 1 303.234 -54.578L203.166 -36.567A206.431 206.431 0 0 0 196.328 -63.791Z"/><path fill="#033744" d="M304.313 -48.198A308.106 308.106 0 0 1 308.038 -6.470L206.385 -4.335A206.431 206.431 0 0 0 203.889 -32.293Z"/></g><circle r="415" fill="none" stroke="#f7fcfc9c" stroke-width="1.8" vector-effect="non-scaling-stroke"/><circle r="206.242" fill="none" stroke="#f6fcfc80" stroke-width="1.8" vector-effect="non-scaling-stroke"/><path class="spectrum-numero" fill="#033744" opacity=".19" transform="rotate(-5.73) translate(-90.27 53.63)" d="M82.43,-34.95C86.9,-61.1 91.92,-79.94 97.48,-91.48 103.05,-103.01 110.16,-108.77 118.82,-108.77 122.09,-108.77 124.5,-107.87 126.03,-106.05 127.57,-104.24 128.34,-102.1 128.34,-99.63 128.34,-96.61 127.31,-94.13 125.24,-92.19 123.18,-90.25 120.83,-89.28 118.22,-89.28 116.3,-89.28 114.34,-90.12 112.32,-91.78 110.31,-93.44 108.85,-94.75 107.94,-95.71 103.36,-90.17 99.07,-79.05 95.06,-62.36 91.06,-45.66 88.55,-30.24 87.55,-16.09L86.34,1.06 79.62,1.06 44.57,-88.76 44.11,-88.76C39.93,-56.93 34.72,-33.93 28.48,-19.75 22.23,-5.58 14.38,1.51 4.91,1.51 1.64,1.51 -0.77,0.63 -2.3,-1.13 -3.84,-2.9 -4.61,-5.09 -4.61,-7.7 -4.61,-10.63 -3.58,-13.07 -1.51,-15.03 0.55,-17 2.87,-17.98 5.44,-17.98 7.55,-17.98 9.59,-17.15 11.56,-15.49 13.52,-13.82 14.93,-12.51 15.79,-11.56 20.87,-17.9 25.54,-29.38 29.8,-46 34.05,-62.62 36.18,-76.8 36.18,-88.53 36.18,-90.49 36.07,-92.16 35.84,-93.51 35.62,-94.87 35.02,-96.13 34.07,-97.29 32.66,-98.95 30.88,-100.11 28.74,-100.77 26.6,-101.42 24.07,-101.9 21.15,-102.2L22.36,-107.19 52.62,-107.19 81.84,-35.01z M166.03,-55.55C167.94,-59.29 169.35,-63.13 170.26,-67.07 171.17,-71.01 171.62,-75.2 171.62,-79.65 171.62,-84.8 170.65,-88.71 168.71,-91.39 166.77,-94.06 163.99,-95.4 160.37,-95.4 156.74,-95.4 153.53,-94.27 150.73,-91.99 147.94,-89.72 145.59,-86.51 143.67,-82.37 142.06,-78.79 140.9,-74.95 140.2,-70.86 139.49,-66.77 139.14,-63.23 139.14,-60.25 139.14,-55.2 140.11,-51.22 142.05,-48.32 143.99,-45.41 146.87,-43.96 150.7,-43.96 153.82,-43.96 156.69,-45.01 159.31,-47.11 161.93,-49.2 164.17,-52.02 166.03,-55.55z M185.14,-77.2C185.14,-72.47 184.26,-67.77 182.5,-63.11 180.74,-58.45 178.29,-54.39 175.17,-50.91 171.9,-47.24 168.11,-44.33 163.8,-42.19 159.5,-40.05 154.55,-38.98 148.96,-38.98 142.21,-38.98 136.63,-41.18 132.23,-45.59 127.82,-49.99 125.62,-55.72 125.62,-62.77 125.62,-73.04 129.12,-81.88 136.12,-89.28 143.12,-96.69 151.6,-100.39 161.57,-100.39 168.88,-100.39 174.63,-98.2 178.83,-93.82 183.04,-89.44 185.14,-83.9 185.14,-77.2z M171.92,-21.53L170.11,-14.05 118.06,-14.05 119.88,-21.53z"/></svg></div><svg aria-hidden="true" class="art-ticket stub-lead" viewBox="-50 -24 100 48"><g transform="rotate(12.03)"><path d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#f4f6f2"/><g opacity="0.33"><path class="art-stub" d="M-50-24H50V-4.8Q42 0 50 4.8V24H-50V4.8Q-42 0-50-4.8Z" fill="#033744"/><path d="M-27 -22.56V22.56" fill="none" stroke="#faf3eb" stroke-width="2" stroke-dasharray="5 6" vector-effect="non-scaling-stroke"/><rect x="-21" y="-17.76" width="65" height="35.52" fill="none" stroke="#faf3eb" stroke-width="1.3" vector-effect="non-scaling-stroke"/><text x="11.5" y="0" fill="#faf3eb" text-anchor="middle" dominant-baseline="central">82</text></g></g></svg><div class="shell ed-head"><h1>Choose a charity <span>to support</span></h1>
<div class="cluster home-intro-actions editorial-actions"><a class="btn" href="{{ url_for('live_campaigns') }}">Live Campaigns</a><a class="btn alt" href="{{ url_for('how_it_works') }}">How It Works</a></div>
<div class="ed-summary"><p class="lede"><span>Your contributions matter. Select a charity</span> <span>campaign and support a cause you believe in.</span></p></div></div></section>
<section class="shell section" id="live-campaigns" tabindex="-1"><div class="section-head"><div><h2>Live Campaigns</h2><p class="muted live-section-intro">Choose a cause to take part in.</p></div></div>
{% if available %}<div class="grid campaign-grid">{% for t in available %}{{ showcase(t) }}{% endfor %}</div>{% else %}<div class="live-strip"><div><strong>There are no live campaigns</strong></div><a class="btn alt" href="{{ url_for('past_campaigns') }}">View Past Campaigns</a></div>{% endif %}</section>
{% if upcoming %}<section class="shell section"><div class="section-head"><h2>Coming Soon</h2></div><div class="grid campaign-grid">{% for t in upcoming %}{{ showcase(t) }}{% endfor %}</div></section>{% endif %}
<section class="shell section"><div class="section-head"><h2>Past Campaigns</h2></div>
{% if tiles_past %}<div class="grid archive-grid">{% for t in tiles_past[:4] %}{{ showcase(t,true) }}{% endfor %}</div>
<div class="recent-index">{% if tiles_past|length > 3 %}<span class="recent-more desktop-count">+{{ tiles_past|length - 3 }} more in the archive</span>{% endif %}
{% if tiles_past|length > 4 %}<span class="recent-more mobile-count">+{{ tiles_past|length - 4 }} more in the archive</span>{% endif %}
<a class="btn alt" href="{{ url_for('past_campaigns') }}">View Past Campaigns</a></div>
{% else %}<p class="muted">There are no past campaigns to display.</p>{% endif %}</section>
<section class="shell section ed-guide" id="how-it-works"><article><h2>How It Works</h2><p class="lede">See how to enter, what happens at checkout, and how to find your ticket numbers.</p>
<a class="btn alt guide-action" href="{{ url_for('how_it_works') }}">Read How It Works</a></article>
<aside><h2>Run a charity campaign</h2><p class="lede">Tell us about the cause you support and the campaign you would like to run.</p>
<a href="{{ url_for('contact') }}">Contact Us</a></aside></section>
    """
    return render(
        body,
        title="Get My Number",
        heading_tag="h2",
        tiles_current=tiles_current,
        tiles_past=tiles_past,
        page_class="campaign-gallery-page",
        flow_progress_pct=None,
        step_current=None,
        step_total=None,
    )

@app.get("/live-campaigns")
def live_campaigns():
    charities = Charity.query.filter_by(show_in_past=False).order_by(Charity.home_rank, Charity.name).all()
    tiles = list(campaign_tiles(c for c in charities if c.slug != "checkout-qa" or not staging_checkout_qa_enabled()))
    return render("""
{% macro showcase(t, past=False) %}
<article class="tile archive-tile"><div class="tile-art">
{% if t.poster %}<img src="{{ campaign_artwork_url(t.slug, t.poster, 'campaign_poster_asset') }}" alt="{{ t.name }} campaign poster" loading="lazy" decoding="async">
{% elif t.img %}<img src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="{{ t.name }} logo" loading="lazy" decoding="async">
{% else %}<b aria-hidden="true">{{ t.name.split()[:2]|map("first")|join("")|upper }}</b>{% endif %}
</div><div class="tile-body"><div><span class="tag">{{ "Past Campaign" if past else t.status.replace("_", " ")|title }}</span></div>
<h3 class="campaign-tile-title">{% if t.img %}<img class="campaign-tile-logo" src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="" width="30" height="30" loading="lazy">{% endif %}<span>{{ t.name }}</span></h3>
{% if t.prizes %}<p class="prize"><span>{{ "Prize" if t.prizes|length == 1 else "Prizes" }}</span> · {{ t.prizes|join(" • ") }}</p>{% endif %}
<div class="muted tile-description">{{ t.about|safe }}</div>
<a class="btn small tile-action{{ ' alt' if past else '' }}" href="{{ url_for('charity_page', slug=t.slug) }}">{{ "View Past Campaign" if past else "View Campaign" }}</a></div></article>
{% endmacro %}
<header class="page-intro"><div class="shell"><h1>Live <span class="accent">Campaigns</span></h1><p class="lede">Choose a cause to take part in.</p></div></header>
{% set available = tiles|selectattr("status","equalto","live")|list %}
{% set upcoming = tiles|selectattr("status","equalto","coming_soon")|list %}
<section class="shell section">
{% if available %}<div class="grid campaign-grid">{% for t in available %}{{ showcase(t) }}{% endfor %}</div>{% else %}
<div class="live-strip"><div><strong>There are no live campaigns</strong></div><a class="btn alt" href="{{ url_for('past_campaigns') }}">View Past Campaigns</a></div>
{% endif %}</section>
{% if upcoming %}<section class="shell section"><div class="section-head"><h2>Coming Soon</h2></div>
<div class="grid campaign-grid">{% for t in upcoming %}{{ showcase(t) }}{% endfor %}</div></section>{% endif %}
    """, tiles=tiles, title="Live Campaigns")


@app.route("/past-campaigns", methods=["GET", "POST"])
def past_campaigns():
    charities = Charity.query.filter_by(show_in_past=True).order_by(
        Charity.home_rank.asc(), Charity.name.asc()
    ).all()
    body = """
{% macro showcase(t, past=False) %}
<article class="tile archive-tile"><div class="tile-art">
{% if t.poster %}<img src="{{ campaign_artwork_url(t.slug, t.poster, 'campaign_poster_asset') }}" alt="{{ t.name }} campaign poster" loading="lazy" decoding="async">
{% elif t.img %}<img src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="{{ t.name }} logo" loading="lazy" decoding="async">
{% else %}<b aria-hidden="true">{{ t.name.split()[:2]|map("first")|join("")|upper }}</b>{% endif %}
</div><div class="tile-body"><div><span class="tag">{{ "Past Campaign" if past else t.status.replace("_", " ")|title }}</span></div>
<h3 class="campaign-tile-title">{% if t.img %}<img class="campaign-tile-logo" src="{{ campaign_artwork_url(t.slug, t.img, 'campaign_receipt_logo') }}" alt="" width="30" height="30" loading="lazy">{% endif %}<span>{{ t.name }}</span></h3>
{% if t.prizes %}<p class="prize"><span>{{ "Prize" if t.prizes|length == 1 else "Prizes" }}</span> · {{ t.prizes|join(" • ") }}</p>{% endif %}
<div class="muted tile-description">{{ t.about|safe }}</div>
<a class="btn small tile-action{{ ' alt' if past else '' }}" href="{{ url_for('charity_page', slug=t.slug) }}">{{ "View Past Campaign" if past else "View Campaign" }}</a></div></article>
{% endmacro %}
<header class="page-intro"><div class="shell"><h1>GetMyNumber <span class="accent">Past Campaigns</span></h1><p class="lede">Explore the charities and causes GetMyNumber has supported. To talk about hosting a campaign, <a href="#contact-us">Contact Us</a>.</p></div></header>
<section class="shell section"><div class="grid archive-grid">
{% for t in tiles %}{{ showcase(t,true) }}{% else %}<p class="muted">There are no past campaigns to display.</p>{% endfor %}
</div></section>
    """
    return contact_form_page(
        body, "GetMyNumber Past Campaigns",
        tiles=list(campaign_tiles(charities)), page_class="campaign-gallery-page",
    )


@app.route("/terms")
def terms():
    body = """
    <header class="page-intro"><div class="shell"><h1>Terms <span class="accent">and Conditions</span></h1></div></header>
<section class="shell narrow section legal">

    <hr class="legal-divider">

    <div class="legal-content">
      <section><h3>1. About the Service</h3>
      <p>Get My Number provides a platform for running charity-linked campaigns (“Campaigns”).
      Campaign availability may be paused, changed, or ended at any time.</p></section>

      <section><h3>2. Donations</h3>
      <p>Where shown, we may place a temporary card authorisation (“hold”) via Stripe before issuing a number.
      Your bank may show this as a pending amount.</p></section>

      <section><h3>3. No Guarantees</h3>
      <p>We do not guarantee uninterrupted availability, or that a Campaign will remain live until a specific time,
      and we may stop a Campaign when tickets are sold out.</p></section>

      <section><h3>4. Acceptable Use</h3>
      <p>You agree not to misuse the site, attempt to access admin/partner areas without authorisation,
      or interfere with security or performance.</p></section>

      <section><h3>5. Use of Site Content</h3>
      <p>All content on this website, including text, branding, layout, design, logos, graphics,
      and underlying code, is owned by or licensed to Get My Number.</p></section>

      <section><h3>6. No Cloning, Scraping or Mirroring</h3>
      <p>You may not copy, reproduce, distribute, mirror, frame, scrape, reverse engineer,
      or create derivative works of any part of this site (including using automated tools,
      AI tools, or “website builders” that attempt to recreate a site from a URL),
      especially for the purpose of creating a competing product or service, without our
      prior written consent.</p></section>

      <section><h3>7. Prohibited Activities</h3>
      <p>You must not: (i) scrape, crawl, mirror, or download site content using automated tools; (ii) bypass security controls or access restricted areas without authorisation; (iii) interfere with site performance, integrity, or security; or (iv) impersonate Get My Number, a campaign, or a campaign organiser.</p></section>

      <hr class="legal-divider">
      <h2>Campaign Terms &amp; Conditions</h2>

      <p>1. The T&amp;Cs shall apply to all the campaigns advertised on Our Website. Our campaigns are intended to raise funds for charities. Get My Number, also known as &ldquo;We&rdquo; or &ldquo;Us&rdquo;, will act as the administrator of all campaigns unless otherwise stated. Each campaign will have its own donation amount to donate to the charity and a closing date and time. Each campaign will state the maximum number of entries Get My Number will accept.</p>

      <p><strong>How To Enter:</strong><br>
      2. The campaign will be open until the date and time specified on Our Website for each campaign.<br>
      3. To enter, you must follow the entry instructions on Our Website. You will be required to provide your name, email, and phone number. You will also be required to authorise a temporary card hold via Stripe before being issued a number. Following this, you will be issued with a number. Your number will be the amount you can donate to the charity to confirm entry.</p>

      <p><strong>Skill / Multiple-Choice Question (where enabled):</strong><br>
      4. Some campaigns include a multiple-choice question (a “skill question”) that must be answered correctly before you can proceed to the temporary card authorisation stage. Where enabled, you will be asked to select one of the available answers and you must answer correctly to continue. To protect fairness and platform integrity, attempts are limited (typically a maximum of three), and the available options may be refreshed between attempts. If you do not answer correctly within the permitted attempts, you may be required to restart your entry journey. Skill questions are used to support campaign compliance and are not intended to provide advice or guidance of any kind.</p>

      <p>5. By entering any campaign on Our Website, you accept these T&amp;Cs and any campaign specific rules set out on Our Website. We recommend that you print and keep safe, or save to your device, a copy of the T&amp;Cs for future reference.</p>

      <p>6. The winner (&ldquo;the Winner&rdquo;) of the campaign will be selected at random from all eligible entries received by the closing date and time. Random selection may be performed by a random number generator.</p>

      <p>7. Campaign entries made via the paid online route are non-refundable. Entries made via the free postal entry route are free. Each entry increases the number of tickets you have and therefore increase your chances of winning and does not affect the outcome of the random draw.</p>

      <p><strong>Cancellations Or Extensions:</strong><br>
      8. We may by notice on Our Website (and/or by email if you have provided an email address) extend the closing date of any campaign. We may also cancel a campaign at any time. If we cancel a campaign, we will notify entrants via Our Website and/or by email.</p>

      <p><strong>Eligibility:</strong><br>
      9. To enter any campaign, you must be aged 18 or over and reside in Great Britain (England, Scotland or Wales).<br>
      10. We may refuse entry and/or void an entry at our discretion.<br>
      11. We may require proof of age, identity and residence. If you do not provide it, your entry may be void and you may forfeit the prize.</p>

      <p>12. You may enter via one of these routes:-<br>
      <br>
      12.1 Paid Online Campaign:<br>
      You may enter online via Our Website by completing the required details and completing the donation to the charity. You will be issued with a number after authorising a temporary hold. You can then complete donation to confirm entry.<br>
      <br>
      12.2 Free Postal Entry:<br>
      You may enter by post by following the requirements set out in Annex 1. Postal entries must be received before the closing date and time. Postal entries have the same chance of winning as paid entries.</p>

      <p><strong>The Prize:</strong><br>
      13. Get My Number does not take any responsibility for the Prize. This is arranged by the Campaign Partner.</p>

      <p><strong>Winners:</strong><br>
      14. Get My Number’s decision as to all matters where we have discretion is final and no correspondence will be entered into.<br>
      15. The Winner must provide any additional information requested, including proof of identity and age.<br>
      16. Get My Number does not take any responsibility for the delivery of the prize. This is arranged by the Campaign Partner.</p>

      <p><strong>Limitation Of Liability:</strong><br>
      17. Get My Number excludes all liability for any loss or damage arising out of or in connection with the campaign, whether in contract, tort (including negligence), breach of statutory duty, or otherwise, including but not limited to indirect or consequential loss.<br>
      18. We do not accept responsibility for entries not successfully completed due to a technical fault, technical malfunction, computer hardware or software failure, satellite, network or server failure of any kind.<br>
      19. We shall not be liable for any loss or damage suffered by you as a result of any act or omission of any third party, including but not limited to the Campaign Partner. Subject to that, your statutory rights are not affected.</p>

      <p><strong>Ownership Of Campaign Entries and Intellectual Property Rights:</strong><br>
      20. All content on this website, including text, branding, design, graphics, and campaign mechanics, are owned by Get My Number or licensed to us. You may not reproduce, scrape, mirror, copy, or otherwise use any part of the website or campaign content without our permission. This includes use of automated tools, AI, or scraping systems to recreate our content or processes. All rights are reserved under applicable intellectual property legislation from time to time in force, anywhere in the world.</p>

      <p><strong>Data Protection And Publicity:</strong><br>
      21. We will process your personal data in accordance with our Privacy Policy. By entering, you agree that we may use your details to administer the campaign, contact you, and (if you win) publish your name and general location (e.g. town/city) on Our Website and/or social media, unless you object on reasonable grounds. We may share your information with the Campaign Partner and third parties involved in administering the campaign, including payment providers (e.g. Stripe). We have no liability for the acts or omissions of any third-party.</p>

      <p><strong>General:</strong><br>
      22. If there is any reason to believe that you are in breach of these T&amp;Cs, We may, at our sole discretion, exclude you from participating in the campaign and/or void any entries.<br>
      23. We reserve the right to hold void, suspend, cancel, or amend the campaign where it becomes necessary to do so.<br>
      24. If any part of these T&amp;Cs is found to be invalid, illegal or unenforceable, the remainder shall continue in full force and effect.</p>

      <p><strong>Annex 1</strong><br>
      <strong>Postal Entry Requirements</strong><br>
      If a campaign offers a free postal entry route, you may enter by post without making any donation. To enter by post:<br><br>

      1. Ensure you meet the campaign eligibility requirements in clause 9.<br>
      2. Send one unenclosed postcard per entry by ordinary first-class or second-class post to the address published on the campaign authorisation page (the “Postal Entry Address”). For convenience, this is typically shown on the authorisation page before you proceed to Stripe.<br>
      3. Your postcard must clearly state:<br>
      • The campaign name<br>
      • Your full name<br>
      • Your date of birth<br>
      • Your full postal address<br>
      • Your email address and<br>
      • Your telephone number.<br><br>

      4. All details must be typed or clearly written. Entries may be rejected if they are illegible, incomplete, altered, reconstructed, forged, or tampered with.<br>
      5. Postal entries must be received before the campaign closing date and time. Entries received after the closing date/time will be disqualified.<br>
      6. Only one entry per envelope/postcard is permitted. Bulk entries or schemes using multiple names/addresses may result in all associated entries being voided.<br>
      7. Postal entries are treated in the same way as online entries for the purpose of the draw and have an equal chance of winning. No donation is required for a valid postal entry.<br>
      8. We do not accept responsibility for postal entries that are lost, mislaid, damaged, or delayed in transit, regardless of cause, and proof of posting is not proof of receipt.</p>

      <p><strong>Annex 2</strong><br>
      <strong>Force Majeure Events</strong><br>
      Force majeure event means any event beyond our reasonable control, including but not limited to:<br>
      1. Acts of God;<br>
      2. Flood, drought, earthquake or other natural disaster;<br>
      3. Epidemic or pandemic;<br>
      4. Terrorist attack, civil war, civil commotion or riots;<br>
      5. Any law or action taken by a government or public authority;<br>
      6. Collapse of buildings, fire, explosion or accident;<br>
      7. Interruption or failure of utility service.</p>

    </div>
</section>
    """
    return render(body, title="Terms", page_class="page-legal")

@app.route("/privacy")
def privacy():
    body = """
    <header class="page-intro"><div class="shell"><h1>Privacy <span class="accent">Policy</span></h1></div></header>
<section class="shell narrow section legal">

    <hr class="legal-divider">

    <div class="legal-content">

      <section><h3>1. What we collect</h3>
      <p>When you enter a Campaign, we collect your name, email address, phone number,
      and your assigned ticket number.</p></section>

      <section><h3>2. Donations</h3>
      <p>Donations/authorisations are processed by Stripe. We do not store full card details on our servers.</p></section>

      <section><h3>3. Why We Use Data</h3>
      <p>We use your details to administer Campaign entries, provide support, prevent fraud/abuse,
      and keep an audit trail of entries.</p></section>

      <section><h3>4. Sharing</h3>
      <p>We may share entry information with the relevant Campaign organiser/charity solely for Campaign administration,
      and with service providers (e.g., Stripe) as required to operate the platform.</p></section>

      <section><h3>5. Skill / Multiple-Choice Questions</h3>
      <p>Where enabled for a campaign, we may present a multiple-choice question that must be answered correctly before you proceed. Your selected answer may be processed to determine whether you can continue. We do not use this information for profiling or marketing. Where session controls are used (e.g. attempt limits), this information is typically stored temporarily and cleared when you complete or restart the entry process.</p></section>

      <section><h3>6. Lawful Basis</h3>
      <p>We process personal data to perform our contract with you when you enter a campaign (for example, to administer your entry and contact you if needed). We may also process data where it is in our legitimate interests to operate and secure the platform, prevent fraud and abuse, maintain audit trails, and improve reliability. Where we send non-essential communications (if any), we will do so only in accordance with applicable law.</p></section>

      <section><h3>7. International Transfers (Stripe)</h3>
      <p>Stripe may process personal data (including payment-related data) in locations outside the UK. Where this occurs, Stripe applies appropriate safeguards for international transfers. Please refer to Stripe’s privacy documentation for more information.</p></section>

      <section><h3>8. Retention</h3>
      <p>We retain entry records (such as name, email, phone (if provided), ticket number, timestamps, and payment reference IDs) for as long as necessary to administer campaigns, handle disputes, comply with legal obligations, and maintain an audit trail. Retention periods may vary by campaign and by legal requirement.</p></section>

      <section><h3>9. Your Rights</h3>
      <p>You may have rights to request access to, correction of, or deletion of your personal data, and to object to or restrict certain processing. You may also have the right to data portability in certain circumstances. These rights are not absolute and may depend on the context and applicable law.</p></section>

      <section><h3>10. Complaints</h3>
      <p>If you have concerns, please contact us first so we can try to resolve them.</p></section>

      <section><h3>11. Contact</h3>
      <p>For privacy queries, please email Get My Number at <a href="mailto:{{ contact_email }}">{{ contact_email }}</a></p>
      <p>Campaign organisers/charities may also act as independent controllers of your data for their own purposes where they receive your entry details for campaign administration.</p></section>

      <section><h3>12. Cookies and Basic Logs</h3>
      <p>We may use essential cookies or similar technologies required for site operation (such as maintaining sessions). Our servers may also log basic technical information (such as IP address, browser type, and timestamps) for security, diagnostics, and fraud prevention.</p></section>
    </div>
</section>
    """
    return render(body, title="Privacy", page_class="page-legal")

@app.route("/site-logo.png")
def site_logo_png():
    return redirect(url_for("favicon_png"), code=301)

@app.route("/gmn-icon.png")
def favicon_png():
    return send_file(os.path.join(BASE_DIR, "gmn-icon.png"), mimetype="image/png")


@app.route("/favicon.ico")
def favicon():
    return redirect(url_for("favicon_png"))


CHECKOUT_COOKIE_LIFETIME = 30 * 60
MULTI_CHECKOUT_COOKIE_LIFETIME = 2 * 60 * 60


def is_multi_checkout(state):
    pending = state.get("pending_entry") or {}
    return pending.get("quantity", 1) > 1 or bool(state.get("multi_order_token"))


def checkout_cookie(attempt_id):
    return f"gmn_checkout_{attempt_id}"


def checkout_serializer(attempt_id):
    return URLSafeTimedSerializer(app.secret_key, salt=checkout_cookie(attempt_id))


def checkout_state():
    # Keep legacy checkout links usable while new tabs use an independent cookie.
    if "checkout_state" in g:
        return g.checkout_state
    attempt_id = request.args.get("attempt")
    if attempt_id is None:
        return session
    if not re.fullmatch(r"[a-f0-9]{32}", attempt_id):
        abort(400)
    data = {}
    cookie = request.cookies.get(checkout_cookie(attempt_id))
    if cookie:
        try:
            data = checkout_serializer(attempt_id).loads(cookie, max_age=CHECKOUT_COOKIE_LIFETIME)
        except BadData:
            try:
                recent = checkout_serializer(attempt_id).loads(cookie, max_age=MULTI_CHECKOUT_COOKIE_LIFETIME)
                if is_multi_checkout(recent):
                    data = recent
            except BadData:
                pass
    g.checkout_attempt = attempt_id
    g.checkout_state = SecureCookieSession(data)
    return g.checkout_state


@app.template_global()
def checkout_url(endpoint, **values):
    if "checkout_attempt" in g:
        values["attempt"] = g.checkout_attempt
    return url_for(endpoint, **values)


def stripe_return_url(endpoint, slug):
    url = checkout_url(endpoint, slug=slug, _external=True)
    separator = "&" if "checkout_attempt" in g else "?"
    return f"{url}{separator}session_id={{CHECKOUT_SESSION_ID}}"


@app.after_request
def save_checkout_state(response):
    if "checkout_state" not in g:
        return response
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "same-origin"
    if g.checkout_state.modified:
        lifetime = MULTI_CHECKOUT_COOKIE_LIFETIME if is_multi_checkout(g.checkout_state) else CHECKOUT_COOKIE_LIFETIME
        response.set_cookie(
            checkout_cookie(g.checkout_attempt),
            checkout_serializer(g.checkout_attempt).dumps(dict(g.checkout_state)),
            max_age=lifetime, secure=True, httponly=True, samesite="Lax",
        )
    return response


FIXED_TICKET_PRICE_HERO = """
      {% if fixed_ticket_price %}
        <p class="fixed-ticket-price fixed-ticket-price--hero"><strong>{{ fixed_ticket_price }}</strong> per ticket · Fixed price</p>
      {% endif %}
"""


@app.route("/<slug>", methods=["GET","POST"])
def charity_page(slug):
    charity = get_charity_or_404(slug)
    poster_data = (getattr(charity, "poster_data", None) or "").strip() or None

    # Auto-switch to sold out if no tickets remain
    refresh_campaign_status(charity)

    status = (getattr(charity, "campaign_status", "live") or "live").strip()
    quantity_limit = ticket_quantity_limit(charity, len(available_numbers(charity)))
    draw_deadline = campaign_draw_deadline(charity)
    campaign_ended = charity.show_in_past or status == "inactive" or campaign_draw_ended(draw_deadline)
    is_blocked = status != "live" or campaign_ended

    # --------------------
    # POST: start Stripe hold
    # --------------------
    if request.method == "POST":
        if is_blocked:
            flash("This campaign is not currently accepting entries.")
            return redirect(url_for("charity_page", slug=charity.slug))

        if request.form.get("accept_campaign_terms") != "yes":
            flash("Please confirm that you agree to the campaign terms and eligibility rules.")
            return redirect(url_for("charity_page", slug=charity.slug))

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        quantity = request.form.get("ticket_quantity", "1")
        if not re.fullmatch(r"[0-9]{1,8}", quantity) or not 1 <= int(quantity) <= max(1, quantity_limit):
            flash("Choose a ticket quantity that is still available.")
            return redirect(url_for("charity_page", slug=charity.slug))

        if not name or not email or not phone:
            flash("Name, Email and Phone are required.")
        else:
            hold_amount_pence = compute_hold_amount_pence(charity)

            # Optional earmark (arm of the charity)
            earmark_arm = (request.form.get("earmark_arm") or "").strip() or None
            earmark_opts = []
            try:
                if getattr(charity, "earmark_enabled", False) and getattr(charity, "earmark_options_json", None):
                    earmark_opts = json.loads(charity.earmark_options_json or "[]") or []
            except Exception:
                earmark_opts = []

            if (not earmark_arm) or (earmark_arm not in earmark_opts):
                earmark_arm = None

            g.checkout_attempt = uuid4().hex
            g.checkout_state = SecureCookieSession()
            g.checkout_state["pending_entry"] = {
                "checkout_token": g.checkout_attempt,
                "slug": charity.slug,
                "name": name,
                "email": email,
                "phone": phone,
                "hold_amount_pence": hold_amount_pence,
                "earmark_arm": earmark_arm,
                "quantity": int(quantity),
                "ticket_unit_pence": ticket_order_unit_pence(charity),
                "ticket_order_mode": ticket_order_mode(charity),
            }

            if getattr(charity, "skill_enabled", False):
                return redirect(checkout_url("skill_gate", slug=charity.slug))

            return redirect(checkout_url("authorise_hold", slug=charity.slug))

    # --------------------
    # GET: stats + page render
    # --------------------
    return render_campaign_entry(charity, poster_data, status, quantity_limit, draw_deadline, campaign_ended, is_blocked)


def render_campaign_entry(charity, poster_data, status, quantity_limit, draw_deadline, campaign_ended, is_blocked, *, demo=False):
    total = charity.max_number
    remaining = total if demo else len(available_numbers(charity))
    remaining_banner = None
    if not is_blocked and not charity.hide_ticket_sales and 0 < remaining <= 10:
        remaining_banner = f"Only {remaining} ticket{'s' if remaining != 1 else ''} left"

    taken = total - remaining
    pct = int((taken / total) * 100) if total else 0
    progress_pct = campaign_progress_fill(charity, status, pct)
    draw_iso = draw_deadline.isoformat() if draw_deadline else None

    step_current, step_total = flow_step_meta(charity, "details")

    body = """
    <div class="cluster"><span class="tag">{{ "Past campaign" if (charity.show_in_past and not demo) else status.replace("_", " ")|title }}</span></div>
    {% if description %}<h3>About the campaign</h3><div class="muted">{{ description|safe }}</div>{% endif %}
    {% if campaign_prizes %}<p><strong>Prize</strong> · {{ campaign_prizes|join(" · ") }}</p>{% endif %}
    {% if charity.winner_name %}<p><strong>Winner</strong> · {{ charity.winner_name }}</p>{% endif %}
    {% if fixed_ticket_price and not (charity.show_in_past and not demo) %}<p><strong>Fixed ticket price · {{ fixed_ticket_price }} per ticket</strong></p>{% endif %}
    {% if (charity.show_in_past and not demo) or campaign_ended %}<p class="notice">This campaign has ended.</p>
    {% elif status == "sold_out" %}<p class="notice">All tickets have been sold.</p>
    {% elif status == "coming_soon" %}<p class="notice">Entries will open when the campaign goes live.</p>
    {% elif remaining_banner %}<p class="notice">{{ remaining_banner }}</p>{% endif %}
      {% if not (charity.show_in_past and not demo) and status == "live" and draw_iso %}
      <div class="countdown-card">
        {% if campaign_ended %}
          <strong role="status">This campaign has ended</strong>
        {% else %}
        <div class="countdown-label">
          <div class="step-label">Raffle draw</div>
          <div>Time left until the draw closes</div>
        </div>
        <div class="countdown-timer" data-target="{{ draw_iso }}">
          <div class="cd-part">
            <div class="cd-value" data-unit="days">--</div>
            <div class="cd-caption">days</div>
          </div>
          <div class="cd-part">
            <div class="cd-value" data-unit="hours">--</div>
            <div class="cd-caption">hours</div>
          </div>
          <div class="cd-part">
            <div class="cd-value" data-unit="minutes">--</div>
            <div class="cd-caption">mins</div>
          </div>
          <div class="cd-part">
            <div class="cd-value" data-unit="seconds">--</div>
            <div class="cd-caption">secs</div>
          </div>
        </div>
        {% endif %}
      </div>
      {% endif %}


    {% if not (charity.show_in_past and not demo) and status in ("live", "sold_out") %}
    <h3>Enter the campaign</h3>
    <div id="campaign-entry"><form class="stack campaign-form" method="post" data-safe-submit{% if demo %} action="{{ url_for('admin_campaign_demo', slug=charity.slug) }}"{% endif %}>
    <fieldset class="stack entry-controls" {% if is_blocked %}disabled{% endif %}>
    <div class="form-grid">
          <label>Full name
            <input type="text" name="name" required{% if demo %} value="Demo Entrant"{% endif %} placeholder="e.g. Sarah Cohen" {% if is_blocked %}disabled{% endif %}>
          </label>

          <label>Email address
            <input type="email" name="email" required{% if demo %} value="demo@example.com"{% endif %} placeholder="name@example.com" {% if is_blocked %}disabled{% endif %}>
          </label>

          <label>Phone number
            <input type="tel" name="phone" required{% if demo %} value="07000000000"{% endif %} placeholder="+44 7xxx xxxxxx" {% if is_blocked %}disabled{% endif %}>
          </label>

          {% if quantity_limit > 1 %}
            <label>Number of tickets
              <select name="ticket_quantity" {% if is_blocked %}disabled{% endif %}>
                {% for count in range(1, quantity_limit + 1) %}
                  <option value="{{ count }}">{{ count }} {{ "ticket" if count == 1 else "tickets" }}</option>
                {% endfor %}
              </select>
            </label>
          {% endif %}


    </div>
          {% set earmark_opts = [] %}
          {% if charity.earmark_enabled and charity.earmark_options_json %}
            {% set earmark_opts = (charity.earmark_options_json | safe_loads_json) %}
          {% endif %}

          {% if earmark_opts and (earmark_opts|length) > 0 %}
            <div style="margin-top:10px; text-align:center;">
              <div class="muted" style="font-size:12px; line-height:1.35; margin-bottom:8px;">
                <strong>Optional:</strong> Select this box to direct your donation to
              </div>

              <div style="display:flex; flex-direction:column; gap:8px; align-items:center;">
                {% for opt in earmark_opts %}
                  <label class="pill outline"
                         style="display:flex;align-items:center;gap:8px;justify-content:center; cursor:pointer; max-width:340px; width:100%; padding:6px 10px; font-size:13px;">
                   <input type="radio"
                          name="earmark_arm"
                          value="{{ opt }}"
                          data-earmark-radio="1"
                          style="transform:scale(1.0);">
                   <span style="font-weight:650;">{{ opt }}</span>
                 </label>
               {% endfor %}
              </div>
            </div>
          {% endif %}


          <input type="hidden" name="accept_campaign_terms" value="yes">
          <p class="campaign-agreement muted center">
            By continuing, you agree to the
            <a href="{{ url_for('terms') }}" target="_blank" rel="noopener">Campaign Terms &amp; Conditions</a>{% if charity.campaign_terms_enabled and campaign_terms %}, the <a href="#campaign-terms">Campaign-specific terms</a>{% endif %}
            and the <a href="{{ url_for('privacy') }}" target="_blank" rel="noopener">Privacy Policy</a>.
          </p>
          <div class="cluster center campaign-entry-actions"><button class="btn" type="submit" {% if is_blocked %}disabled{% endif %}>{{ "Continue" if charity.preauth_page_enabled else "Get My Number" }}</button></div>
    </fieldset></form></div>
        <script>
        (function () {
          // Full-pill deselect while keeping normal radio UI
          const labels = document.querySelectorAll('label.pill input[data-earmark-radio="1"]');
          if (!labels.length) return;

          // Map each radio -> its label
          const radios = Array.from(labels);
          const radioToLabel = new Map();

          radios.forEach((r) => {
            const lab = r.closest("label");
            if (lab) radioToLabel.set(r, lab);
          });

          radios.forEach((r) => {
            const lab = radioToLabel.get(r);
            if (!lab) return;

            // Capture whether it was already checked BEFORE the click toggles it
            lab.addEventListener("mousedown", function () {
              r.dataset.preChecked = r.checked ? "1" : "0";
            });

            // Handle click on the whole pill (label)
            lab.addEventListener("click", function (e) {
              if (r.dataset.preChecked === "1") {
                // It was already selected: cancel default label behaviour and uncheck
                e.preventDefault();
                r.checked = false;
              }
              r.dataset.preChecked = "0";
            });
          });
        })();
        </script>
    {% endif %}
    <div class="campaign-progress"><p><strong>Tickets sold</strong>
    {% if not charity.hide_ticket_sales %}<span>{{ taken }} of {{ total }} · {{ pct }}%</span>{% endif %}</p>
    <progress value="{{ progress_pct }}" max="100" {% if charity.hide_ticket_sales %}aria-hidden="true"{% else %}aria-label="Tickets sold"{% endif %}></progress></div>
    {% if charity.campaign_terms_enabled and campaign_terms %}
    <section id="campaign-terms" class="campaign-terms-panel" aria-labelledby="campaign-terms-title">
      <h2 id="campaign-terms-title">Campaign Terms and Conditions</h2>
      <div class="campaign-rich-text">{{ campaign_terms|safe }}</div>
    </section>
    {% endif %}
    {% if (charity.show_in_past and not demo) %}<div class="cluster"><a class="btn alt" href="{{ url_for('past_campaigns') }}">Back to Past Campaigns</a><a href="{{ url_for('live_campaigns') }}">Browse Live Campaigns</a></div>{% endif %}
    {% if draw_iso %}
    <script>
      (function(){
        const el = document.querySelector('.countdown-timer');
        if (!el) return;
        const targetStr = el.dataset.target;
        const target = new Date(targetStr);

        function pad(n){ return n < 10 ? '0' + n : '' + n; }

        function update(){
          const now = new Date();
          let diff = target - now;
          if (diff <= 0){
            const message = document.createElement('strong');
            message.setAttribute('role', 'status');
            message.textContent = 'This campaign has ended';
            el.closest('.countdown-card').replaceChildren(message);
            const entry = document.getElementById('campaign-entry');
            if (!entry) return;
            entry.classList.add('form-disabled');
            entry.querySelectorAll('input, select, textarea, button').forEach(control => control.disabled = true);
            clearInterval(timer);
            return;
          }
          const totalSeconds = Math.floor(diff / 1000);
          const days = Math.floor(totalSeconds / 86400);
          const hours = Math.floor((totalSeconds % 86400) / 3600);
          const mins = Math.floor((totalSeconds % 3600) / 60);
          const secs = totalSeconds % 60;

          const dEl = el.querySelector('[data-unit="days"]');
          const hEl = el.querySelector('[data-unit="hours"]');
          const mEl = el.querySelector('[data-unit="minutes"]');
          const sEl = el.querySelector('[data-unit="seconds"]');

          if (dEl) dEl.textContent = days;
          if (hEl) hEl.textContent = pad(hours);
          if (mEl) mEl.textContent = pad(mins);
          if (sEl) sEl.textContent = pad(secs);
        }

        const timer = setInterval(update, 1000);
        update();
      })();
    </script>
    {% endif %}
    """
    return render(
        body,
        charity=charity,
        total=total,
        remaining=remaining,
        remaining_banner=remaining_banner,
        fixed_ticket_price=fixed_ticket_price_label(charity),
        quantity_limit=quantity_limit,
        taken=taken,
        pct=pct,
        progress_pct=progress_pct,
        title=charity.name,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "details"),
        draw_iso=draw_iso,
        campaign_ended=campaign_ended,
        poster_data=poster_data,
        description=campaign_description(charity),
        campaign_prizes=_parse_prizes(charity.prizes_json or ""),
        campaign_terms=clean_campaign_terms(charity.campaign_terms_html or ""),
        status=status,
        is_blocked=is_blocked,
        demo=demo, demo_screen="entry" if demo else None
    )

SKILL_PAGE_STYLES = """
        <style>
          /* Make the OUTER main card (the layout <section class="card">) pure white on /skill only */
          .page-skill{
            background:#ffffff !important;
            border:1px solid rgba(207,227,234,0.95) !important;
          }

          /* 2x2 grid for the answers */
          .skill-options{
            display:grid;
            grid-template-columns:repeat(var(--answer-columns, 2), minmax(0, 1fr));
            gap:12px;
            margin-top:12px;
          }

          /* each answer tile */
          .skill-options label.pill{
            background:#ffffff !important;
            border:1px solid rgba(207,227,234,0.95) !important;
            border-radius:14px !important;
            padding:14px 14px !important;
            box-shadow:none !important;
          }

          .skill-options label.pill span{
            font-size:16px !important;
            color:#12313d !important;
          }

          .skill-options input[type="radio"]:checked + span,
          .skill-options input[type="checkbox"]:checked + span{
            background:transparent !important;
          }

          /* FORCE skill answers to be pure white (override global .pill styles) */
          .skill-options .pill{
            background:#ffffff !important;
          }

          .skill-options .pill:hover{
            background:#ffffff !important;
          }

          .skill-options input:checked + span,
          .skill-options .pill:has(input:checked){
            background:#ffffff !important;
          }
     
          /* Buttons: side-by-side and not full-width */
          .skill-actions{
            display:flex;
            gap:10px;
            justify-content:center;
            align-items:center;
            margin-top:14px;
            flex-wrap:wrap;
          }

          .btn.btn-skill{
            width:auto !important;
            min-width:160px;
            padding:12px 16px !important;
          }

          /* Terms below buttons */
          .skill-terms{
            margin-top:12px;
            font-size:12px;
            text-align:center;
          }

          /* Only stack to 1 column on very small screens */
          @media (max-width:560px){
            .skill-options{ grid-template-columns:1fr; }
          }
        </style>
"""


@app.route("/<slug>/skill", methods=["GET", "POST"])
def skill_gate(slug):
    flow = checkout_state()
    charity = get_charity_or_404(slug)
    if charity.show_in_past:
        flash("This campaign has ended.")
        return redirect(url_for("charity_page", slug=charity.slug))

    pending = flow.get("pending_entry")
    if not pending or pending.get("slug") != charity.slug:
        flash("We could not find your details. Please start again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if not getattr(charity, "skill_enabled", False):
        return _continue_after_skill(charity)

    step_current, step_total = flow_step_meta(charity, "skill")

    extra_questions = safe_loads_json(charity.extra_skill_questions_json)
    if extra_questions:
        return multi_skill_gate(charity, extra_questions, step_current, step_total)

    q = (getattr(charity, "skill_question", "") or "").strip()
    correct = (getattr(charity, "skill_correct_answer", "") or "").strip()
    answers = _parse_skill_answers(getattr(charity, "skill_answers_json", "") or "")
    display_count = int(getattr(charity, "skill_display_count", 4) or 4)

    # fail-safe: misconfigured => skip
    if (not q) or (not correct):
        return _continue_after_skill(charity)

    def make_options():
        return _choose_skill_options(answers, correct, display_count=display_count)

    def continue_url():
        # Always go to the Authorise Hold page after passing the skill gate
        # (Authorise page is GET, and it posts to /start-hold safely)
        return checkout_url("authorise_hold", slug=charity.slug)

    # -----------------------
    # GET: render page once
    # -----------------------
    if request.method == "GET":
        # On first load, if no options exist, create them
        flow["skill_slug"] = charity.slug
        if flow.get("skill_attempts") is None:
            flow["skill_attempts"] = 0

        if not flow.get("skill_options"):
            flow["skill_options"] = make_options()

        body = """
        <form id="skillForm" class="stack question-form" method="post">
          <h3>{{ q }}</h3>
          {% if img %}<img src="{{ img }}" alt="Question image" class="question-image">{% endif %}
          <div id="optionsWrap" class="form-grid answer-grid" style="--answer-columns:{{ 3 if options|length == 6 else 2 }}">
            {% for opt in options %}<label class="answer panel"><input type="radio" name="answer" value="{{ opt }}" required><span>{{ opt }}</span></label>{% endfor %}
          </div>
          <p id="skillAlert" class="notice error" role="alert" {% if not last_attempt %}style="display:none"{% endif %}>{% if last_attempt %}This is your last attempt.{% endif %}</p>
          <div class="question-actions"><a class="btn alt question-back" href="{{ url_for('charity_page', slug=charity.slug) }}"><span aria-hidden="true">←</span> Back</a><button id="skillSubmit" class="btn" type="submit">Submit answer</button></div>
        </form>
        <script>
        (function(){
          const form = document.getElementById("skillForm");
          const alertBox = document.getElementById("skillAlert");
          const optionsWrap = document.getElementById("optionsWrap");
          const submitBtn = document.getElementById("skillSubmit") || form.querySelector('button[type="submit"]');

          function showError(msg){
            alertBox.style.display = "block";
            alertBox.textContent = msg;
          }
          function clearError(){
            alertBox.style.display = "none";
            alertBox.textContent = "";
          }
          function renderOptions(options){
            optionsWrap.replaceChildren();
            optionsWrap.style.setProperty("--answer-columns", options.length === 6 ? "3" : "2");
            (options || []).forEach(opt => {
              const label = document.createElement("label");
              label.className = "answer panel";

              const input = document.createElement("input");
              input.type = "radio";
              input.name = "answer";
              input.value = opt;
              input.required = true;
              const text = document.createElement("span");
              text.textContent = opt;
              label.append(input, text);
              optionsWrap.appendChild(label);
            });
          }

          form.addEventListener("submit", async function(e){
            e.preventDefault();
            clearError();

            const fd = new FormData(form);
            const chosen = fd.get("answer");
            if(!chosen){
              showError("Please select an answer.");
              return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = "Checking…";

            try{
              const res = await fetch(window.location.pathname + window.location.search, {
                method: "POST",
                headers: { "X-Requested-With": "fetch" },
                body: fd
              });

              // If server forces a redirect response, fall back
              if (res.redirected) {
                window.location.href = res.url;
                return;
              }

              const data = await res.json();

              if (data.ok && data.redirect){
                window.location.href = data.redirect;
                return;
              }

              if (data.locked && data.redirect){
                window.location.href = data.redirect;
                return;
              }

              if (data.options){
                renderOptions(data.options);
              }

              if (data.message){
                showError(data.message);
              } else {
                showError("Incorrect answer. Please try again.");
              }

            } catch(err){
              showError("Something went wrong. Please try again.");
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = "Submit answer";
            }
          });
        })();
        </script>
        """
        return render(
            body,
            charity=charity,
            q=q,
            img=getattr(charity, "skill_image_data", None),
            options=flow.get("skill_options") or make_options(),
            step_current=step_current,
            step_total=step_total,
            flow_progress_pct=flow_progress_pct(charity, "skill"),
            last_attempt=bool(flow.get("skill_attempts")),
            skill_page_styles=SKILL_PAGE_STYLES,
            page_class="page-skill",
            title=f"Skill check – {charity.name}",
        )

    # -----------------------
    # POST: AJAX validate
    # -----------------------
    wants_json = request.headers.get("X-Requested-With") == "fetch"

    # If not AJAX, just send back to GET (keeps behaviour sane)
    if not wants_json:
        return redirect(checkout_url("skill_gate", slug=charity.slug))

    posted = (request.form.get("answer") or "").strip()
    options = flow.get("skill_options") or []
    if flow.get("skill_slug") != charity.slug or not options:
        # reset session options if lost
        flow["skill_slug"] = charity.slug
        flow["skill_options"] = make_options()
        return {"ok": False, "remaining": max(0, 2 - int(flow.get("skill_attempts", 0) or 0)),
                "options": flow["skill_options"], "message": "Please try again."}, 200

    if posted not in options:
        return {"ok": False, "remaining": max(0, 2 - int(flow.get("skill_attempts", 0) or 0)),
                "options": options, "message": "Please select one of the available answers."}, 200

    # Correct
    if posted.lower() == correct.lower():
        flow["skill_passed"] = True
        flow.pop("skill_options", None)
        return {"ok": True, "redirect": continue_url()}, 200

    # Incorrect
    attempts = int(flow.get("skill_attempts", 0) or 0) + 1
    flow["skill_attempts"] = attempts
    remaining = max(0, 2 - attempts)

    if attempts >= 2:
        # lock out (clear pending so they must restart)
        flow.pop("pending_entry", None)
        flow.pop("skill_options", None)
        flow.pop("skill_slug", None)
        flow.pop("skill_passed", None)
        flow.pop("skill_attempts", None)
        flash("Both attempts were incorrect. Start again to continue.")
        return {"locked": True, "redirect": url_for("charity_page", slug=charity.slug)}, 200

    # regenerate fresh options for retry
    flow["skill_options"] = make_options()
    return {
        "ok": False,
        "remaining": remaining,
        "options": flow["skill_options"],
        "message": "Incorrect answer. This is your last attempt — the options have been refreshed."
    }, 200

def multi_skill_gate(charity, extra_questions, step_current, step_total):
    flow = checkout_state()
    questions = [{
        "question": charity.skill_question,
        "answers": _parse_skill_answers(charity.skill_answers_json),
        "correct": charity.skill_correct_answer,
        "count": charity.skill_display_count,
    }, *extra_questions]
    version = sha256(json.dumps(questions, sort_keys=True).encode()).hexdigest()
    progress = flow.get("multi_skill_progress")
    if not progress or progress["version"] != version:
        progress = {"version": version, "seed": uuid4().hex,
                    "attempts": [0] * len(questions), "passed": [False] * len(questions)}

    for index, question in enumerate(questions):
        answers = question["answers"]
        correct = question["correct"]
        if not question["question"] or correct not in answers or len(answers) < 2:
            flash("This campaign’s questions are temporarily unavailable.")
            return redirect(url_for("charity_page", slug=charity.slug))
        rng = random.Random(f"{progress['seed']}:{index}:{progress['attempts'][index]}")
        others = [answer for answer in answers if answer != correct]
        rng.shuffle(others)
        question["options"] = [correct, *others[:max(1, int(question.get("count") or 4) - 1)]]
        rng.shuffle(question["options"])

    if request.method == "POST":
        if not compare_digest(request.form.get("quiz_token", "").encode(), progress["seed"].encode()):
            abort(400)
        for index, question in enumerate(questions):
            if progress["passed"][index]:
                continue
            answer = request.form.get(f"answer_{index}")
            if answer not in question["options"]:
                continue
            if answer == question["correct"]:
                progress["passed"][index] = True
            else:
                progress["attempts"][index] += 1
        if all(progress["passed"]):
            flow["skill_passed"] = True
            flow.pop("multi_skill_progress", None)
            return _continue_after_skill(charity)
        if any(attempts >= 2 for attempts in progress["attempts"]):
            flow.pop("pending_entry", None)
            flow.pop("multi_skill_progress", None)
            flow.pop("skill_passed", None)
            flash("Both attempts for a question were incorrect. Start again to continue.")
            return redirect(url_for("charity_page", slug=charity.slug))
    flow["multi_skill_progress"] = progress

    return render("""
    <form class="stack question-form" method="post">
      <input type="hidden" name="quiz_token" value="{{ progress.seed }}">
      {% for question in questions %}
        {% set i = loop.index0 %}
        {% set columns = 3 if question.options|length == 6 else (4 if questions|length == 4 and question.options|length == 4 else 2) %}
        <div class="stack question-group" role="group" aria-labelledby="skill-question-{{ i }}">
          <h3 id="skill-question-{{ i }}">{{ question.question }}</h3>
          {% if loop.first and charity.skill_image_data %}
            <img src="{{ charity.skill_image_data }}" alt="Question image" class="question-image">
          {% endif %}
          {% if progress.passed[i] %}
            <p class="muted">Answered correctly</p>
          {% else %}
            {% if progress.attempts[i] %}
              <div class="notice error" role="alert" style="margin-bottom:12px;">Incorrect answer. This is your last attempt — the options have been refreshed.</div>
            {% endif %}
            <div class="form-grid answer-grid" style="--answer-columns:{{ columns }}">
              {% for option in question.options %}
                <label class="answer panel">
                  <input type="radio" name="answer_{{ i }}" value="{{ option }}" required>
                  <span>{{ option }}</span>
                </label>
              {% endfor %}
            </div>
          {% endif %}
        </div>
      {% endfor %}
      <div class="question-actions"><a class="btn alt question-back" href="{{ url_for('charity_page', slug=charity.slug) }}"><span aria-hidden="true">←</span> Back</a><button id="skillSubmit" class="btn" type="submit">Submit answer</button></div>
    </form>
    """, charity=charity, questions=questions, progress=progress, title="Campaign questions",
        page_class="page-skill", skill_page_styles=SKILL_PAGE_STYLES,
        step_current=step_current, step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "skill"))


def flow_step_meta(charity, page_key: str):
    """Treat the entry review and embedded payment form as one checkout step."""
    steps = ["details"]
    if charity.skill_enabled:
        steps.append("skill")
    steps.append("checkout")
    if not charity.fixed_price_enabled:
        steps.append("reveal")
    steps.append("confirmed")
    current = steps.index(page_key) + 1 if page_key in steps else None
    return current, len(steps)


def flow_progress_pct(charity, page_key: str):
    current, total = flow_step_meta(charity, page_key)
    if not current or not total:
        return None
    # e.g. step 1/4 => 25, step 4/4 => 100
    pct = int(round((current / total) * 100))
    return max(0, min(100, pct))

def _continue_after_skill(charity):
    """
    After skill gate success (or if disabled), continue your existing flow:
      - if preauth_page_enabled => /<slug>/authorise
      - else => create Stripe checkout hold (same as current POST flow)
    """
    # Always go to Authorise Hold after passing the skill gate
    return redirect(checkout_url("authorise_hold", slug=charity.slug))

@app.route("/<slug>/authorise", methods=["GET"])
def authorise_hold(slug):
    flow = checkout_state()
    charity = get_charity_or_404(slug)
    if charity.show_in_past:
        flash("This campaign has ended.")
        return redirect(url_for("charity_page", slug=charity.slug))

    pending = flow.get("pending_entry")
    if not pending or pending.get("slug") != charity.slug:
        flash("We could not find your details. Please start again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if getattr(charity, "skill_enabled", False) and not flow.get("skill_passed"):
        return redirect(checkout_url("skill_gate", slug=charity.slug))

    return render_checkout_review(charity, pending)


def render_checkout_review(charity, pending, *, demo_next=None):
    hold_pence = int(pending.get("hold_amount_pence") or 0)
    min_hold = int(charity.max_number or 0) * 100
    if hold_pence < min_hold:
        hold_pence = min_hold

    hold_gbp = int(hold_pence // 100)
    quantity = pending.get("quantity", 1)

    multiple = quantity > 1
    fixed = pending["ticket_order_mode"] == "fixed" if multiple else charity.fixed_price_enabled
    automatic = pending["ticket_order_mode"] == "auto" if multiple else charity.auto_capture_enabled
    ticket_words = "your tickets" if multiple else "your ticket"

    if fixed:
        total_pence = pending["ticket_unit_pence"] * quantity if multiple else charity.fixed_ticket_price_pence
        price_gbp = format_pounds(total_pence)
        ticks_block = build_ticks_block([
            f"You will be charged <strong>&pound;{price_gbp}</strong> for {ticket_words}",
            "Payment is processed immediately at checkout",
            "Your confirmation page will show your ticket numbers" if multiple else
            "Your confirmation page will show your ticket number",
        ], wrap_card=False)

        title_text = "Confirm your purchase"
        intro_1 = f"You are about to purchase {quantity} tickets at a fixed price." if multiple else "You are about to purchase a ticket at a fixed price."
        intro_2 = "You can pay securely at checkout."
        button_text = "Continue to Checkout"

    else:
        hold_pence = pending["ticket_unit_pence"] * quantity if multiple else int(pending.get("hold_amount_pence") or 0)
        hold_gbp = int(hold_pence // 100)
        hold_label = display_amount_pounds(hold_pence) if multiple else hold_gbp

        ticks_block = build_ticks_block([
            f"<strong>&pound;{hold_label}</strong> will be temporarily held on your card",
            "You will be allocated random numbers after authorisation" if multiple else
            "You will be allocated a random number after authorisation",
            f"Any remaining hold will be released and returned to you.",
        ], wrap_card=False)

        title_text = "Confirm Your Entry"
        intro_1 = "We will place a temporary card authorisation to reserve your entry."
        intro_2 = ("Once your number is revealed, you are committed to "
                   "<strong>confirming your donation</strong> in support of the charity.")
        if multiple:
            intro_2 = "Once your numbers are revealed, you can confirm your donation in support of the charity."
        if automatic:
            if multiple:
                intro_2 = ("When you press Get My Number, you agree to be charged the combined value of your "
                           "ticket numbers in GBP. Any unused portion of the hold is released after the charge.")
            else:
                intro_2 = (
                    f"When you press Get My Number, you agree to be charged the revealed number in GBP "
                    f"(£1 to £{charity.max_number}). Any unused portion of the hold is released after the charge."
                )
        button_text = "Continue to Card Authorisation"

    step_current, step_total = flow_step_meta(charity, "checkout")

    body = """
    {% if fixed_ticket_price %}<p><strong>Fixed ticket price · {{ fixed_ticket_price }} per ticket</strong></p>{% endif %}
      <p class="muted">{% if fixed_ticket_price %}You will pay the total below at checkout. Your ticket numbers will appear on the confirmation page.{% else %}You will authorise the maximum amount below at checkout. {{ intro_2|safe }}{% endif %}</p>
      <dl class="summary-list checkout-facts"><dt>Tickets</dt><dd>{{ quantity }}</dd><dt>{{ "Total to pay" if fixed_ticket_price else "Maximum temporary hold" }}</dt><dd>{{ checkout_amount }}</dd></dl>

      <p class="payment-foot"><span class="payment-lock" aria-hidden="true"></span><span>Stripe securely processes all Card Payments. GetMyNumber does not store card details</span></p>
      {% if demo_next %}<div class="cluster"><a class="btn" href="{{ demo_next }}">Skip Card Payment</a></div>{% else %}
      <form method="post" data-safe-submit action="{{ checkout_url('start_hold', slug=charity.slug) }}" class="cluster">
        <button class="btn" type="submit">
          Continue to Checkout
        </button>
      </form>{% endif %}

      {% if charity.postal_entry_enabled %}
      <details style="margin-top:14px">
        <summary class="pill" style="cursor:pointer;display:inline-flex;align-items:center;gap:8px">
          Free Postal Entry
        </summary>
        <div class="card" style="margin-top:10px">
          <p class="muted" style="margin:0 0 10px 0">
            A free postal entry route is available for this campaign.
            This offers the same chance of winning and does not require a donation. 
            Your entry must be received before the closing time shown on this campaign page.
          </p>

          <p style="margin:0 0 10px 0"><strong>Send your postal entry to:</strong><br>
          {{ postal_address }}</p>

          <div class="muted" style="font-size:12px;line-height:1.5">
            <strong>Postal entry terms (summary):</strong><br>
            • Include your full name, date of birth, email address, phone number, full postal address and the campaign “{{ charity.slug }}”.<br>
            • One postal entry per envelope. Multiple entries in one envelope may be rejected.<br>
            • Entries must be legible and received before the draw time/closing date.<br>
            • No purchase or donation is required for postal entries.<br></p>
          </div>
        </div>
      </details>
      {% endif %}
    """
    return render(
        body,
        charity=charity,
        ticks_block=ticks_block,
        quantity=quantity,
        checkout_amount="£" + (price_gbp if fixed else display_amount_pounds(hold_pence)),
        fixed_ticket_price=f"£{display_amount_pounds(total_pence // quantity)}" if fixed else None,
        title_text=title_text,
        intro_1=intro_1,
        intro_2=intro_2,
        button_text=button_text,
        hold_gbp=hold_gbp,
        postal_address=POSTAL_ENTRY_ADDRESS,
        stripe_checkout_preconnect=not demo_next,
        demo_next=demo_next, demo_screen="checkout" if demo_next else None,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "checkout"),
        title=(f"{charity.name} – Checkout" if getattr(charity, "fixed_price_enabled", False) else "Authorise hold")
    )

def reserve_fixed_checkout(charity, pending, token, account, amount):
    for _ in range(12):
        reservation = db.session.get(FixedCheckout, token)
        if reservation:
            entry = reservation.entry
            if entry and entry.charity_id == charity.id:
                return reservation
            return None
        number = assign_number(charity)
        if number is None:
            return None
        entry = Entry(
            charity_id=charity.id,
            payment_ref=next_payment_ref(charity.id), number=number,
            name=pending["name"], email=pending["email"], phone=pending.get("phone"),
            earmark_arm=pending.get("earmark_arm"), stripe_account_id=account,
            payment_intent_id=f"pending:{token}",
            number_display_pending=True,
        )
        reservation = FixedCheckout(token=token, entry=entry, amount_pence=amount,
                                    stripe_account_id=account)
        db.session.add(reservation)
        try:
            db.session.commit()
            return reservation
        except IntegrityError:
            db.session.rollback()
    return None


def price_to_pence(value, fallback=0):
    if value is None:
        return fallback
    try:
        pence = Decimal(value or "0") * 100
        if pence.is_finite() and 0 <= pence <= 99_999_999 and pence == int(pence):
            return int(pence)
    except (InvalidOperation, ValueError, OverflowError):
        pass
    return fallback


@app.template_filter("pounds")
def format_pounds(pence):
    pounds, remainder = divmod(pence or 0, 100)
    return f"{pounds}.{remainder:02d}"


def display_amount_pounds(pence):
    return format_pounds(pence).removesuffix(".00")


def pending_fixed_entry(entry):
    return (entry.payment_intent_id or "").startswith("pending:") or (
        bool(entry.auto_capture_intent) and not entry.paid
    )


def mutable_entries(query):
    return query.filter(Entry.payment_intent_id.is_(None)
                        | ~Entry.payment_intent_id.startswith("pending:")).filter(
        Entry.auto_capture_intent.is_(None) | Entry.paid.is_(True)
    )


def delete_entries(query):
    entry_ids = query.with_entities(Entry.id)
    FixedCheckout.query.filter(FixedCheckout.entry_id.in_(entry_ids)).delete(synchronize_session=False)
    return query.delete(synchronize_session=False)


def stripe_field(obj, key):
    return obj[key] if obj is not None and key in obj else None


def expanded_receipt_url(payment):
    charge = stripe_field(payment, "latest_charge")
    if charge and not isinstance(charge, str):
        return stripe_field(charge, "receipt_url")
    return None


def payment_receipt_url(payment, account):
    receipt_url = expanded_receipt_url(payment)
    charge = stripe_field(payment, "latest_charge")
    if receipt_url or (charge and not isinstance(charge, str)):
        return receipt_url
    payment_id = stripe_field(payment, "id")
    if not payment_id:
        return None
    try:
        charges = stripe.Charge.list(payment_intent=payment_id, limit=1, stripe_account=account)
        return getattr(charges.data[0], "receipt_url", None) if charges.data else None
    except stripe.StripeError:
        app.logger.warning("Stripe receipt link unavailable")
        return None


def reconcile_fixed_checkout(reservation, account, intent):
    if reservation.stripe_account_id != account:
        return None
    if (stripe_field(intent, "status") != "succeeded" or stripe_field(intent, "currency") != "gbp"
            or stripe_field(intent, "amount_received") != reservation.amount_pence or not stripe_field(intent, "id")):
        return None
    marker = f"pending:{reservation.token}"
    Entry.query.filter_by(id=reservation.entry_id, payment_intent_id=marker, paid=False).update(
        {"payment_intent_id": intent["id"], "paid": True, "paid_at": datetime.utcnow(),
         "donation_amount_pence": reservation.amount_pence},
        synchronize_session=False,
    )
    db.session.commit()
    entry = db.session.get(Entry, reservation.entry_id)
    if entry and entry.paid and entry.payment_intent_id == intent["id"]:
        return entry
    return None



def order_entries(order):
    return Entry.query.filter_by(ticket_order_token=order.token).order_by(Entry.payment_ref).all()


def reserve_ticket_order(charity, pending, account):
    token = pending["checkout_token"]
    quantity = pending["quantity"]
    for _ in range(12):
        order = db.session.get(TicketOrder, token)
        if order:
            return order if order.charity_id == charity.id and order.state != "released" else None
        available = available_numbers(charity)
        if not 2 <= quantity <= ticket_quantity_limit(charity, len(available)):
            return None
        unit_pence = ticket_order_unit_pence(charity)
        if unit_pence < 100:
            return None
        mode = ticket_order_mode(charity)
        if unit_pence != pending["ticket_unit_pence"] or mode != pending["ticket_order_mode"]:
            return None
        numbers = random.sample(available, quantity)
        order = TicketOrder(
            token=token, charity=charity, quantity=quantity, unit_pence=unit_pence,
            checkout_expires_at=int(datetime.now(timezone.utc).timestamp()) + 35 * 60,
            numbers_json=json.dumps(numbers),
            mode=mode, stripe_account_id=account,
            optional_donation=mode == "manual" and charity.optional_donation_enabled,
            allow_zero=mode == "manual" and (charity.optional_donation_enabled
                                              or charity.continue_without_donating_enabled),
        )
        db.session.add(order)
        try:
            db.session.flush()
            first_ref = next_payment_ref(charity.id)
            for offset, number in enumerate(numbers):
                db.session.add(Entry(
                    charity_id=charity.id, ticket_order_token=token, number=number,
                    number_display_pending=True,
                    payment_ref=first_ref + offset, name=pending["name"],
                    email=pending["email"], phone=pending.get("phone"),
                    earmark_arm=pending.get("earmark_arm"), stripe_account_id=account,
                    payment_intent_id=f"pending:{token}",
                    hold_amount_pence=unit_pence if mode != "fixed" else None,
                ))
            db.session.commit()
            return order
        except IntegrityError:
            db.session.rollback()
    return None


def release_ticket_order(order, *, reserved_only=False):
    states = ("reserved",) if reserved_only else ("reserved", "authorised")
    query = TicketOrder.query.filter(TicketOrder.token == order.token, TicketOrder.state.in_(states))
    if reserved_only:
        query = query.filter(TicketOrder.capture_pence.is_(None))
    changed = query.update({"state": "released"}, synchronize_session=False)
    if changed:
        Entry.query.filter_by(ticket_order_token=order.token, paid=False).delete(synchronize_session=False)
    db.session.commit()


def staging_checkout_qa_enabled():
    return (
        os.getenv("RENDER_SERVICE_ID") == "srv-dbvk8jg8v5cc73au2ju0"
        and STRIPE_SECRET_KEY.startswith(("sk_test_", "rk_test_"))
    )


def embedded_checkout_enabled():
    if staging_checkout_qa_enabled():
        return STRIPE_PUBLISHABLE_KEY.startswith("pk_test_")
    return (
        live_stripe_mode()
        and STRIPE_PUBLISHABLE_KEY.startswith("pk_live_")
        and os.getenv("LIVE_EMBEDDED_CHECKOUT") == "1"
    )


def live_stripe_mode():
    return (
        os.getenv("RENDER_SERVICE_ID") == "srv-d46fe8mmcj7s73ee4dn0"
        and STRIPE_SECRET_KEY.startswith(("sk_live_", "rk_live_"))
    )


def gmn_receipts_enabled():
    return staging_checkout_qa_enabled() or (
        live_stripe_mode() and os.getenv("LIVE_GMN_RECEIPTS") == "1"
    )


def create_payment_checkout(charity, endpoint, *, idempotency_key=None, **options):
    return_url = stripe_return_url(endpoint, charity.slug)
    if embedded_checkout_enabled():
        options.update(
            ui_mode="embedded_page",
            redirect_on_completion="always",
            return_url=return_url,
            branding_settings={
                "background_color": "#ffffff",
                "button_color": "#00796f",
                "border_style": "pill",
            },
        )
        if idempotency_key:
            idempotency_key += "-embedded-brand-v1"
    else:
        options.update(
            success_url=return_url,
            cancel_url=url_for("charity_page", slug=charity.slug, _external=True),
        )
    if idempotency_key:
        options["idempotency_key"] = idempotency_key
    return stripe.checkout.Session.create(**options)


def open_payment_checkout(charity, checkout, account, return_endpoint, *, fixed):
    if not embedded_checkout_enabled():
        return redirect(checkout.url)
    checkout_state()["embedded_payment"] = {
        "slug": charity.slug,
        "session_id": checkout.id,
        "account": account,
        "return_endpoint": return_endpoint,
        "fixed": fixed,
    }
    return redirect(checkout_url("embedded_payment", slug=charity.slug), code=303)


@app.get("/<slug>/checkout")
def embedded_payment(slug):
    if not embedded_checkout_enabled():
        abort(404)
    charity = get_charity_or_404(slug)
    payment = checkout_state().get("embedded_payment")
    if not payment or payment["slug"] != charity.slug:
        return redirect(url_for("charity_page", slug=charity.slug))

    try:
        checkout = stripe.checkout.Session.retrieve(
            payment["session_id"], stripe_account=payment["account"],
        )
    except stripe.StripeError:
        return (
            "We couldn’t load the payment form. Refresh this page to try again.",
            503,
            {"Cache-Control": "no-store"},
        )
    if stripe_field(checkout, "livemode") is not live_stripe_mode():
        abort(409)
    if checkout.status == "complete":
        return redirect(checkout_url(
            payment["return_endpoint"], slug=charity.slug, session_id=checkout.id,
        ))
    if checkout.status != "open":
        flash("This payment session has expired. Please start again.")
        return redirect(url_for("charity_page", slug=charity.slug))
    if not checkout.client_secret:
        abort(409)

    step_current, step_total = flow_step_meta(charity, "checkout")
    body = """

    <div class="stack stripe-frame-panel">
      <h2 class="checkout-screen-label">{{ heading }}</h2>
      <div id="stripe-payment"></div>
      <p id="stripe-payment-status" class="muted" role="status">Loading checkout…</p>
    </div>
    <script src="https://js.stripe.com/endive/stripe.js"></script>
    <script>
    (async () => {
      const status = document.getElementById('stripe-payment-status');
      try {
        const stripe = Stripe({{ publishable_key|tojson }}, {stripeAccount: {{ account|tojson }}});
        const checkout = await stripe.createEmbeddedCheckoutPage({
          fetchClientSecret: async () => {{ client_secret|tojson }}
        });
        checkout.mount('#stripe-payment');
        status.hidden = true;
      } catch {
        status.textContent = 'Checkout could not load. Refresh this page to try again.';
      }
    })();
    </script>
    """
    return render(
        body, charity=charity,
        heading="Pay for your tickets" if payment["fixed"] else "Authorise your card",
        publishable_key=STRIPE_PUBLISHABLE_KEY, account=payment["account"],
        client_secret=checkout.client_secret, stripe_checkout_preconnect=True,
        layout_mode="layout-narrow payment-layout", page_class="embedded-payment-card",
        step_current=step_current, step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "checkout"),
    ), 200, {"Cache-Control": "no-store", "Referrer-Policy": "same-origin"}


def log_staging_checkout_qa(order, step):
    if staging_checkout_qa_enabled() and order.charity.slug == "checkout-qa":
        paid_entries = Entry.query.filter_by(ticket_order_token=order.token, paid=True).count()
        logging.getLogger("gunicorn.error").info(
            "Staging Checkout QA %s: mode=%s quantity=%s paid_entries=%s paid_pence=%s",
            step, order.mode, order.quantity, paid_entries, order.capture_pence,
        )


def start_ticket_order(charity, pending):
    account = (charity.stripe_account_id or "").strip()
    if not account.startswith("acct_"):
        flash("This charity is not connected for payments yet.")
        return redirect(url_for("charity_page", slug=charity.slug))
    order = reserve_ticket_order(charity, pending, account)
    if not order:
        flash("The ticket price or availability may have changed. Please start again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if order.state != "reserved":
        return redirect(checkout_url("ticket_order_finish", slug=charity.slug))
    metadata = {"multi_order_token": order.token, "charity_slug": charity.slug}
    fixed = order.mode == "fixed"
    intent_data = {"metadata": metadata, "receipt_email": pending["email"]}
    if not fixed:
        intent_data["capture_method"] = "manual"
    try:
        checkout = create_payment_checkout(
            charity, "ticket_order_return",
            mode="payment", customer_email=pending["email"],
            metadata=metadata, idempotency_key=f"multi-checkout-{order.token}",
            expires_at=order.checkout_expires_at,
            line_items=[{
                "price_data": {
                    "currency": "gbp",
                    "unit_amount": order.unit_pence,
                    "product_data": {"name": f"{charity.name} – {'Ticket' if fixed else 'Temporary card authorisation per ticket'}"},
                },
                "quantity": order.quantity,
            }],
            payment_intent_data=intent_data,
            stripe_account=order.stripe_account_id,
        )
    except stripe.InvalidRequestError as error:
        app.logger.warning(
            "Multi-ticket checkout rejected: code=%s parameter=%s request=%s detail=%s",
            error.code, error.param, error.request_id,
            "checkout_expiry" if "expires_at" in str(error) else
            "payment_method" if "payment method" in str(error).lower() else "other",
        )
        release_ticket_order(order, reserved_only=True)
        flash("We couldn’t start checkout. No payment was taken.")
    except stripe.StripeError:
        flash("Checkout is temporarily unavailable. Please try again.")
        return redirect(checkout_url("authorise_hold", slug=charity.slug))
    else:
        return open_payment_checkout(
            charity, checkout, order.stripe_account_id, "ticket_order_return", fixed=fixed,
        )
    return redirect(url_for("charity_page", slug=charity.slug))


def current_ticket_order(slug):
    flow = checkout_state()
    pending = flow.get("pending_entry") or {}
    token = pending.get("checkout_token") or flow.get("multi_order_token")
    order = db.session.get(TicketOrder, token) if token else None
    if not order or order.charity.slug != slug:
        abort(403)
    return flow, order


def matches_ticket_order(order, intent):
    return (
        stripe_field(intent, "currency") == "gbp"
        and stripe_field(intent, "amount") == order.unit_pence * order.quantity
        and stripe_field(stripe_field(intent, "metadata"), "multi_order_token") == order.token
        and bool(stripe_field(intent, "id"))
        and order.payment_intent_id in (None, intent["id"])
    )


def complete_ticket_order(order, intent):
    if not matches_ticket_order(order, intent):
        return False
    amount = order.unit_pence * order.quantity if order.mode == "fixed" else order.capture_pence
    if amount is None:
        return False
    if amount == 0:
        if stripe_field(intent, "status") != "canceled":
            return False
    elif stripe_field(intent, "status") != "succeeded" or stripe_field(intent, "amount_received") != amount:
        return False
    if order.state == "released":
        return False
    if order.state == "paid":
        receipt_url = expanded_receipt_url(intent)
        if receipt_url and not order.receipt_url:
            order.receipt_url = receipt_url
            db.session.commit()
        return True
    entries = order_entries(order)
    if len(entries) != order.quantity:
        return False
    order.payment_intent_id = intent["id"]
    order.state = "paid"
    order.receipt_url = expanded_receipt_url(intent) or order.receipt_url
    paid_at = datetime.utcnow()
    base, remainder = divmod(amount, len(entries))
    matches_numbers = amount == sum(json.loads(order.numbers_json)) * 100
    for index, entry in enumerate(entries):
        entry.payment_intent_id = intent["id"]
        entry.paid = True
        entry.paid_at = entry.paid_at or paid_at
        entry.receipt_url = order.receipt_url
        if order.mode == "fixed":
            entry.donation_amount_pence = order.unit_pence
        elif matches_numbers:
            entry.donation_amount_pence = entry.number * 100
        else:
            entry.donation_amount_pence = base + int(index < remainder)
    db.session.commit()
    return True


@app.get("/<slug>/ticket-order/return")
def ticket_order_return(slug):
    flow, order = current_ticket_order(slug)
    session_id = request.args.get("session_id")
    if not session_id or order.state == "released":
        abort(409)
    try:
        checkout = stripe.checkout.Session.retrieve(
            session_id, expand=["payment_intent.latest_charge"], stripe_account=order.stripe_account_id,
        )
    except stripe.StripeError:
        return ("We couldn’t verify checkout. Refresh to try again.", 503)
    if stripe_field(stripe_field(checkout, "metadata"), "multi_order_token") != order.token:
        abort(403)
    intent = stripe_field(checkout, "payment_intent")
    if not matches_ticket_order(order, intent):
        abort(409)
    if order.mode == "fixed":
        if not complete_ticket_order(order, intent):
            return ("Your payment is still being verified. Refresh to try again.", 409)
    elif order.state != "paid":
        if stripe_field(intent, "status") == "requires_capture":
            if order.state == "reserved":
                TicketOrder.query.filter_by(token=order.token, state="reserved").update(
                    {"payment_intent_id": intent["id"], "state": "authorised"},
                    synchronize_session=False,
                )
                db.session.commit()
        elif not complete_ticket_order(order, intent):
            return ("Your card authorisation could not be verified.", 409)
    flow["multi_order_token"] = order.token
    flow.pop("pending_entry", None)
    return redirect(checkout_url("ticket_order_finish", slug=slug))


def capture_ticket_order(order, amount):
    if amount is None or not 0 <= amount <= order.unit_pence * order.quantity:
        return False
    TicketOrder.query.filter_by(token=order.token, state="authorised", capture_pence=None).update(
        {"capture_pence": amount}, synchronize_session=False,
    )
    db.session.commit()
    if order.state == "paid":
        return order.capture_pence == amount
    if order.state != "authorised" or order.capture_pence != amount:
        return False
    account = order.stripe_account_id
    intent = stripe.PaymentIntent.retrieve(order.payment_intent_id, expand=["latest_charge"], stripe_account=account)
    if not matches_ticket_order(order, intent):
        return False
    if stripe_field(intent, "status") == "requires_capture":
        options = {"stripe_account": account, "idempotency_key": f"multi-settle-{order.token}"}
        if amount:
            if (stripe_field(intent, "amount_capturable") or 0) < amount:
                return False
            intent = stripe.PaymentIntent.capture(order.payment_intent_id, amount_to_capture=amount,
                                                   expand=["latest_charge"], **options)
        else:
            intent = stripe.PaymentIntent.cancel(order.payment_intent_id, **options)
    return complete_ticket_order(order, intent)


@app.post("/<slug>/ticket-order/reveal")
def ticket_order_reveal(slug):
    flow, order = current_ticket_order(slug)
    if flow.get("multi_order_token") != order.token:
        abort(403)
    reveal_token = flow.get("multi_reveal_token", "")
    if not reveal_token or not compare_digest(request.headers.get("X-Reveal-Token", "").encode(), reveal_token.encode()):
        abort(403)
    if order.state not in ("authorised", "paid"):
        return jsonify(error="These tickets are no longer reserved."), 409
    numbers = json.loads(order.numbers_json)
    confirmation_shown = request.form.get("confirmation_shown") == "1"
    if confirmation_shown or "shown" in request.form:
        if flow.get("multi_reveal_started") != order.token:
            abort(403)
        pending_entries = Entry.query.filter_by(ticket_order_token=order.token, number_display_pending=True)
        if confirmation_shown:
            if order.mode != "fixed" or order.state != "paid":
                abort(403)
            pending_entries.update({"number_display_pending": False}, synchronize_session=False)
        else:
            number = request.form.get("shown", type=int)
            if number not in numbers or order.mode == "fixed":
                abort(403)
            pending_entries.filter_by(number=number).update(
                {"number_display_pending": False}, synchronize_session=False,
            )
        all_shown = pending_entries.first() is None
        if all_shown:
            flow["multi_numbers_revealed"] = order.token
        db.session.commit()
        if all_shown and order.state == "paid":
            release_queued_reveal_receipts(Entry.query.filter_by(ticket_order_token=order.token).first())
        return ("", 204)

    amount = sum(numbers) * 100
    if order.mode == "auto" and order.state != "paid":
        try:
            complete = capture_ticket_order(order, amount)
        except stripe.StripeError:
            complete = False
        if not complete:
            return jsonify(error="We couldn’t verify your payment yet. Please retry."), 503
    flow["multi_reveal_started"] = order.token
    return jsonify(numbers=numbers, total=amount // 100)


def build_hold_summary():
    return """<dl class="summary-list checkout-facts" aria-label="Card hold and donation summary">
    <dt>Held</dt><dd>£<span id="hold-amt"></span></dd>
    <dt>Donation</dt><dd>£<span id="pay-amt"></span></dd>
    <dt>Released</dt><dd>£<span id="release-amt"></span></dd>
    </dl>"""

HOLD_SUMMARY_CARD = """
    {{ ticks_block|safe }}
"""


CONFIRMATION_CONFETTI = """
<script>
(() => {
function celebrateConfirmation(){
 if(matchMedia('(prefers-reduced-motion: reduce)').matches)return;
 const canvas=document.createElement('canvas');
 canvas.className='full-confetti';canvas.setAttribute('aria-hidden','true');document.body.append(canvas);
 const ctx=canvas.getContext('2d');
 if(!ctx){canvas.remove();return;}
 const colours=['#006e61','#2ca78e','#ade0bd','#e1b670','#3b9881','#c99ac3'];
 const particles=[];
 const end=performance.now()+1500;
 let last=performance.now(),previousBurst=0;
 function frame(now){
  if(!canvas.isConnected)return;
  const width=canvas.clientWidth,height=canvas.clientHeight,dpr=devicePixelRatio||1;
  const px=Math.round(width*dpr),py=Math.round(height*dpr);
  if(canvas.width!==px||canvas.height!==py){canvas.width=px;canvas.height=py;}
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,width,height);
  const step=Math.min(2,(now-last)/16.67);last=now;
  if(now<=end&&now-previousBurst>=16){
   previousBurst=now;
   const x=Math.random()*width;
   for(let i=0;i<10;i++){
    const angle=(Math.random()-.5)*80*Math.PI/180;
    const speed=13+Math.random()*11;
    particles.push({x,y:0,vx:Math.sin(angle)*speed,vy:Math.cos(angle)*speed,age:0,angle:Math.random()*6.3,colour:colours[i%colours.length]});
   }
  }
  for(let i=particles.length-1;i>=0;i--){
   const p=particles[i];
   p.x+=p.vx*step;p.y+=p.vy*step;p.vx*=Math.pow(.975,step);p.vy=p.vy*Math.pow(.96,step)+.19*step;p.age+=step;p.angle+=.15*step;
   if(p.age>=200||p.y>height+30){particles.splice(i,1);continue;}
   ctx.save();ctx.translate(p.x,p.y);ctx.rotate(p.angle);ctx.globalAlpha=Math.min(1,(200-p.age)/50);ctx.fillStyle=p.colour;ctx.fillRect(-3,-4,6,8*Math.cos(p.angle)+2);ctx.restore();
  }
  if(now<=end||particles.length)requestAnimationFrame(frame);else canvas.remove();
 }
 requestAnimationFrame(frame);
}
celebrateConfirmation();
})();
</script>
"""


FIXED_CONFIRMATION = """
    {% if fixed_ticket_price %}<p><strong>Fixed ticket price · {{ fixed_ticket_price }} per ticket</strong></p>{% endif %}
    <p class="center confirmation-thanks">{{ charity.name }} appreciates your donation. Thank you!</p>
    {% set shown_numbers = ticket_numbers or ([entry.number] if entry and entry.number is not none else []) %}
    {% if shown_numbers %}
    <h3 class="center">Your ticket {{ "number" if shown_numbers|length == 1 else "numbers" }}</h3>
    <div class="ticket-numbers center">{% for number in shown_numbers %}<span class="ticket-number">{{ number }}</span>{% endfor %}</div>
    {% endif %}
    <dl class="summary-list checkout-facts"><dt>{{ "Demo total" if demo_screen else "Paid" }}</dt><dd>£{{ paid_gbp }}</dd></dl>
    {% if receipt_url %}<div class="cluster center confirmation-receipt"><a href="{{ receipt_url }}" target="_blank" rel="noopener">View Receipt</a></div>{% endif %}
    <div class="cluster center confirmation-links">
      {% if demo_screen %}<a class="btn alt" href="{{ url_for('admin_charities') }}">Back to Manage Campaigns</a>
      <a class="btn" href="{{ url_for('admin_campaign_demo', slug=charity.slug) }}">Restart Demo</a>{% else %}
      <a class="btn alt" href="{{ url_for('home') }}">Back to Homepage</a>
      <a class="btn" href="{{ url_for('charity_page', slug=charity.slug) }}">Back to {{ charity.name }}</a>{% endif %}
    </div>
    {% if reveal_token and (entry or fixed_order_confirmation) %}
      <script>
      window.addEventListener("DOMContentLoaded", () => {
        const paint = () => new Promise(resolve => requestAnimationFrame(resolve));
        async function acknowledgeConfirmation() {
          await paint();
          await paint();
          {% if fixed_order_confirmation %}
          const endpoint = {{ checkout_url('ticket_order_reveal', slug=charity.slug)|tojson }};
          const body = new URLSearchParams({confirmation_shown:'1'});
          {% else %}
          const endpoint = {{ checkout_url('acknowledge_revealed_number', entry_id=entry.id)|tojson }};
          const body = undefined;
          {% endif %}
          for (let attempt = 0; attempt < 3; attempt++) {
            try {
              const response = await fetch(endpoint, {
                method:"POST", keepalive:true, body, headers:{"X-Reveal-Token":{{ reveal_token|tojson }}}
              });
              if (response.ok || response.status === 403 || response.status === 404) return;
            } catch {}
          }
        }
        acknowledgeConfirmation();
      });
      </script>
    {% endif %}
    """ + CONFIRMATION_CONFETTI


TICKET_WHEEL = """
    <div id="wheel-zone" class="reveal-wheel center" aria-hidden="true" style="display:none">
      <div class="wheel-wrap"><span class="wheel-pin"></span><div id="wheel" class="wheel-face"></div><span class="wheel-centre"></span></div>
      <p class="muted">Spinning.</p>
    </div>
"""


@app.route("/<slug>/ticket-order", methods=["GET", "POST"])
def ticket_order_finish(slug):
    flow, order = current_ticket_order(slug)
    if flow.get("multi_order_token") != order.token or order.state not in ("authorised", "paid"):
        abort(409)
    numbers = json.loads(order.numbers_json)
    match_pence = sum(numbers) * 100
    if request.method == "POST":
        if flow.get("multi_numbers_revealed") != order.token:
            abort(403)
        if order.state != "paid":
            if order.capture_pence is not None:
                amount = order.capture_pence
            elif order.allow_zero and request.form.get("no_donation") == "1":
                amount = 0
            elif order.optional_donation:
                amount = price_to_pence(request.form.get("amount_gbp"), -1)
            else:
                amount = match_pence
            if (amount < 0 or (amount == 0 and not order.allow_zero) or 0 < amount < 100
                    or amount > order.unit_pence * order.quantity):
                flash("Choose a donation within the authorised amount.")
            else:
                try:
                    if not capture_ticket_order(order, amount):
                        flash("We couldn’t verify your donation. Please try again.")
                except stripe.StripeError:
                    flash("We couldn’t verify your donation. Please try again.")
        return redirect(checkout_url("ticket_order_finish", slug=slug))

    paid = order.state == "paid"
    if paid and order.mode == "fixed":
        flow["multi_reveal_started"] = order.token
        log_staging_checkout_qa(order, "confirmed directly after checkout")
        total_paid = format_pounds(order.unit_pence * order.quantity)
        charity = order.charity
        step, steps = flow_step_meta(charity, "confirmed")
        return render(
            FIXED_CONFIRMATION, charity=charity, entry=None, ticket_numbers=numbers, paid_gbp=total_paid,
            fixed_order_confirmation=True, reveal_token=flow.setdefault("multi_reveal_token", uuid4().hex),
            receipt_url=order.receipt_url, title=f"{charity.name} – Thank you",
            fixed_ticket_price=f"£{display_amount_pounds(order.unit_pence)}",
            ticks_block_final=build_ticks_block([
                f"Paid <strong>&pound;{total_paid}</strong> to <strong>{escape(charity.name)}</strong>",
                "Your entry has been confirmed",
            ], wrap_card=False),
            step_current=step, step_total=steps, flow_progress_pct=100,
        )

    if paid and flow.get("multi_numbers_revealed") == order.token:
        log_staging_checkout_qa(order, "confirmed after reveal")
        return render_donation_confirmation(None, order.charity, order.receipt_url,
                                            ticket_order=order, ticket_numbers=numbers)

    hold_total = order.unit_pence * order.quantity
    ticks_block = build_hold_summary()
    phase = "reveal"
    step, steps = flow_step_meta(order.charity, phase)
    return render("""
    <div class="stack reveal-controls"><p id="reveal-instructions" class="muted center">Press the button to reveal your ticket numbers.</p><button id="reveal-btn" class="btn reveal-start" type="button">Get My Number</button><p id="reveal-status" class="muted center" role="status" style="display:none">Revealing your ticket numbers.</p>
        """ + TICKET_WHEEL + """
        <ol id="multi-numbers" class="ticket-numbers center reveal-numbers" aria-label="Your ticket numbers"></ol>
        <div id="result" class="reveal-result stack" style="display:none">
          <span id="multi-total" hidden></span>

          <div id="confirm-card" class="stack">
            """ + HOLD_SUMMARY_CARD + """

            {% if order.mode == "manual" and not paid %}
            <form method="post" action="{{ checkout_url('ticket_order_finish', slug=slug) }}" data-safe-submit class="stack reveal-actions">
              {% if order.optional_donation %}
              <label style="display:flex;align-items:center;gap:10px;justify-content:center;flex-wrap:wrap;">
                <span>Donation amount (GBP)</span>
                <input type="number" id="multi-amount" name="amount_gbp" min="0" max="{{ hold_total|pounds }}"
                       step="0.01" required style="max-width:140px;width:140px;text-align:center;">
              </label>
              <div class="row" style="gap:10px;flex-wrap:wrap;margin-top:10px;">
                <button type="button" class="pill" id="use-total">Use my numbers (£<span id="use-total-value"></span>)</button>
              </div>
              {% endif %}
              <button class="btn" type="submit">Continue to Confirmation</button>
              {% if order.allow_zero %}
              <div class="cluster center">
                <button class="link-button" type="submit" name="no_donation" value="1" formnovalidate>Continue without donating</button>
              </div>
              {% endif %}
            </form>
            {% else %}
            <a class="btn" style="width:100%;margin-top:12px;" href="{{ checkout_url('ticket_order_finish', slug=slug) }}">Continue to Confirmation</a>
            {% endif %}
          </div></div></div>
    <script>
    (() => {
      const button = document.getElementById('reveal-btn');
      const status = document.getElementById('reveal-status');
      const instructions = document.getElementById('reveal-instructions');
      const numbers = document.getElementById('multi-numbers');
      const zone = document.getElementById('wheel-zone');
      const wheel = document.getElementById('wheel');
      const endpoint = {{ checkout_url('ticket_order_reveal', slug=slug)|tojson }};
      const headers = {'X-Reveal-Token': {{ token|tojson }}};
      const amount = document.getElementById('multi-amount');
      const holdPence = {{ hold_total|tojson }};
      const totalLabel = document.getElementById('multi-total');
      const useTotal = document.getElementById('use-total');
      const formatAmount = pence => (pence / 100).toFixed(pence % 100 ? 2 : 0);
      let acknowledged = 0;
      let matchingPence = 0;

      function updateAmounts(donationPence) {
        document.getElementById('hold-amt').textContent = formatAmount(holdPence);
        document.getElementById('pay-amt').textContent = formatAmount(donationPence);
        document.getElementById('release-amt').textContent = formatAmount(holdPence - donationPence);
      }

      if (amount) {
        amount.addEventListener('input', () => {
          if (amount.validity.valid) updateAmounts(Math.round(Number(amount.value) * 100));
        });
        useTotal.addEventListener('click', () => {
          amount.value = formatAmount(matchingPence);
          updateAmounts(matchingPence);
        });
      }

      async function spin(number) {
        if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        zone.style.display = 'block';
        wheel.style.transition = 'none';
        wheel.style.transform = 'rotate(0deg)';
        void wheel.offsetWidth;
        const segment = 360 / 36;
        const landing = Math.round(((number * 23) % 360) / segment) * segment + segment / 2;
        wheel.style.transition = 'transform 3.2s cubic-bezier(0.12, 0.75, 0.18, 1)';
        wheel.style.transform = 'rotate(' + (360 * 7 + landing) + 'deg)';
        await new Promise(resolve => setTimeout(resolve, 3400));
      }

      button.addEventListener('click', async () => {
        button.disabled = true;
        button.style.display = 'none';
        status.style.display = 'block';
        instructions.hidden = true;
        status.textContent = 'Revealing your ticket numbers…';
        try {
          const response = await fetch(endpoint, {method: 'POST', headers});
          const result = await response.json();
          if (!response.ok) throw new Error(result.error || "Could not reveal your numbers.");
          for (let index = acknowledged; index < result.numbers.length; index++) {
            const number = result.numbers[index];
            if (numbers.children.length === index) {
              await spin(number);
              const chip = document.createElement('li');
              chip.className = 'ticket-number';
              chip.textContent = number;
              numbers.appendChild(chip);
              status.textContent = 'Ticket ' + (index + 1) + ' of ' + result.numbers.length + ': ' + number;
            }
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            const acknowledgement = await fetch(endpoint, {
              method: 'POST', headers, body: new URLSearchParams({shown: number}), keepalive: true
            });
            if (!acknowledgement.ok) throw new Error('Your number is shown. Press Get My Number to retry the update.');
            acknowledged++;
          }
          if (totalLabel) {
            matchingPence = Math.round(result.total * 100);
            totalLabel.textContent = formatAmount(matchingPence);
            updateAmounts(matchingPence);
            if (amount) {
              amount.value = formatAmount(matchingPence);
              document.getElementById('use-total-value').textContent = formatAmount(matchingPence);
            }
          }
          zone.style.display = 'none';
          status.style.display = 'none';
          document.getElementById('result').style.display = 'grid';
          button.remove();
        } catch (error) {
          zone.style.display = 'none';
          status.textContent = error.message;
          button.style.display = '';
          button.disabled = false;
        }
      });
    })();
    </script>
    """, charity=order.charity, title="Hold Confirmed" if order.mode != "fixed" else "Your Ticket Numbers",
        order=order, slug=slug, paid=paid, ticks_block=ticks_block, hold_total=hold_total,
        step_current=step, step_total=steps, flow_progress_pct=flow_progress_pct(order.charity, phase),
        token=flow.setdefault("multi_reveal_token", uuid4().hex))


def handle_ticket_order_event(kind, account, obj, token):
    order = db.session.get(TicketOrder, token)
    if order is None or order.stripe_account_id != account:
        return
    if kind == "checkout.session.expired":
        if stripe_field(obj, "status") == "expired" and stripe_field(obj, "payment_status") == "unpaid":
            release_ticket_order(order, reserved_only=True)
        return
    if not matches_ticket_order(order, obj):
        raise ValueError("Stripe event does not match the ticket order")
    if kind == "payment_intent.canceled" and order.capture_pence != 0:
        release_ticket_order(order)
        return
    if not complete_ticket_order(order, obj):
        raise ValueError("Could not reconcile the ticket order")
    if kind == "payment_intent.succeeded":
        log_staging_checkout_qa(order, "reconciled payment_intent.succeeded")
        entrants = order_entries(order)
        if entrants:
            send_automatic_entrant_receipt(entrants[0], account, obj, order=order)
        send_charity_receipt(
            order.charity, json.loads(order.numbers_json), account, obj,
            entrant=entrants[0] if entrants else None,
        )


@app.route("/<slug>/start-hold", methods=["POST"])
def start_hold(slug):
    flow = checkout_state()
    charity = get_charity_or_404(slug)

    pending = flow.get("pending_entry")
    if not pending or pending.get("slug") != charity.slug:
        flash("We could not find your details. Please start again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if getattr(charity, "skill_enabled", False) and not flow.get("skill_passed"):
        return redirect(checkout_url("skill_gate", slug=charity.slug))

    if charity.show_in_past or charity.campaign_status != "live" or campaign_draw_ended(campaign_draw_deadline(charity)):
        flash("This campaign is no longer accepting entries.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if pending.get("quantity", 1) > 1:
        return start_ticket_order(charity, pending)

    hold_amount_pence = int(pending.get("hold_amount_pence") or 0)

    # Enforce minimum hold = max_number * 100 (always)
    min_hold = int(charity.max_number or 0) * 100
    if hold_amount_pence < min_hold:
        hold_amount_pence = min_hold

    acct = (getattr(charity, "stripe_account_id", None) or "").strip()
    if not acct.startswith("acct_"):
        flash("This charity is not connected for payouts yet. Please contact support.")
        return redirect(url_for("charity_page", slug=charity.slug))

    # ===== NEW: Fixed-price flow (charge immediately) =====
    if getattr(charity, "fixed_price_enabled", False):
        price_pence = int(getattr(charity, "fixed_ticket_price_pence", 0) or 0)
        if price_pence < 100:  # require at least £1
            flash("This campaign is temporarily unavailable. Please try again later.")
            return redirect(url_for("charity_page", slug=charity.slug))

        token = pending.get("checkout_token")
        if not token:
            token = uuid4().hex
            pending["checkout_token"] = token
            flow["pending_entry"] = pending
        reservation = reserve_fixed_checkout(charity, pending, token, acct, price_pence)
        if not reservation:
            flash("No tickets are available. Please start again.")
            return redirect(url_for("charity_page", slug=charity.slug))
        if reservation.entry.paid:
            flash("This entry is already confirmed.")
            return redirect(url_for("charity_page", slug=charity.slug))
        acct = reservation.stripe_account_id
        price_pence = reservation.amount_pence
        metadata = {"charity_slug": charity.slug, "flow": "fixed_price",
                    "reservation_token": token}

        try:
            checkout = create_payment_checkout(
                charity, "success",
                mode="payment",
                customer_email=reservation.entry.email,
                metadata=metadata,
                idempotency_key=f"fixed-checkout-{token}",
                line_items=[{
                    "price_data": {
                        "currency": "gbp",
                        "product_data": {"name": f"{charity.name} – Ticket"},
                        "unit_amount": price_pence,
                    },
                    "quantity": 1,
                }],
                payment_intent_data={
                    "receipt_email": reservation.entry.email,
                    "metadata": metadata,
                },
                stripe_account=acct,
            )
            return open_payment_checkout(charity, checkout, acct, "success", fixed=True)
        except Exception as e:
            app.logger.error(f"Stripe session create error (fixed price): {e}")
            flash("We could not start the payment. Please try again.")
            return redirect(url_for("charity_page", slug=charity.slug))

    else:
        if not available_numbers(charity):
            flash("This campaign is no longer accepting entries.")
            return redirect(url_for("charity_page", slug=charity.slug))
        # Keep one Stripe hold per embedded or automatic checkout attempt.
        checkout_options = {}
        if charity.auto_capture_enabled or embedded_checkout_enabled():
            if not pending.get("checkout_token"):
                pending["checkout_token"] = uuid4().hex
                flow["pending_entry"] = pending
            checkout_options["idempotency_key"] = f"auto-hold-{pending['checkout_token']}"
        # Create Stripe Checkout Session for the hold (manual capture)
        try:
            checkout = create_payment_checkout(
                charity, "hold_success",
                mode="payment",
                customer_email=pending.get("email") or None,
                line_items=[{
                    "price_data": {
                        "currency": "gbp",
                        "product_data": {"name": f"{charity.name} – Temporary card authorisation"},
                        "unit_amount": hold_amount_pence,
                    },
                    "quantity": 1,
                }],
                payment_intent_data={
                    "capture_method": "manual",
                    "receipt_email": pending.get("email") or None,  
                    "metadata": {
                        "charity_slug": charity.slug,
                        "flow": "hold_then_capture",
                        "auto_capture": "1" if charity.auto_capture_enabled else "0",
                    }
                },
                stripe_account=acct,
                **checkout_options,
            )
        except Exception as e:
            app.logger.error(f"Stripe session create error (start_hold): {e}")
            flash("We could not start the card authorisation. Please try again.")
            return redirect(url_for("charity_page", slug=charity.slug))

        pending["hold_checkout_id"] = checkout.id
        pending["hold_auto_capture"] = charity.auto_capture_enabled
        flow["pending_entry"] = pending
        return open_payment_checkout(charity, checkout, acct, "hold_success", fixed=False)

@app.route("/<slug>/hold-success")
def hold_success(slug):
    """
    Step 1 & 2:
      - Called as success_url of Stripe Checkout Session A (the hold)
      - Verifies the PaymentIntent is authorised
      - Assigns a raffle number
      - Creates an Entry storing the PaymentIntent ID
      - Shows a page with the number and a 'Confirm & Pay' button
        that will capture from the existing hold.
    """
    flow = checkout_state()
    charity = get_charity_or_404(slug)

    # Fixed-price campaigns do NOT use the hold-success page
    if getattr(charity, "fixed_price_enabled", False):
        flash("This campaign uses fixed-price tickets. Please continue from the campaign page.")
        return redirect(url_for("charity_page", slug=charity.slug))

    session_id = request.args.get("session_id")
    if not session_id:
        flash("Missing donation information. Please try again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    # Retrieve Checkout Session AND expand the PaymentIntent
    try:
        acct = (getattr(charity, "stripe_account_id", None) or "").strip()

        checkout_session = stripe.checkout.Session.retrieve(
            session_id,
            expand=["payment_intent"],
            stripe_account=acct,
        )

    except Exception as e:
        app.logger.error(f"Stripe retrieve error (hold_success): {e}")
        flash("We could not verify your card hold. Please try again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    payment_intent = checkout_session["payment_intent"]

    # For a hold, the PaymentIntent should be authorised
    valid_statuses = ("requires_capture", "succeeded")
    if not payment_intent or payment_intent["status"] not in valid_statuses:
        app.logger.warning(
            f"Unexpected PaymentIntent status in hold_success: "
            f"{payment_intent['status'] if payment_intent else 'none'}"
        )
        flash("Donation not completed. Please try again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    existing = Entry.query.filter_by(
        charity_id=charity.id,
        payment_intent_id=payment_intent["id"],
    ).first()
    if existing:
        pending = flow.get("pending_entry") or {}
        if flow.get("reveal_entry_id") != existing.id:
            if (not existing.auto_capture_intent or pending.get("hold_checkout_id") != session_id
                    or pending.get("slug") != charity.slug):
                abort(403)
            flow["reveal_entry_id"] = existing.id
        if existing.paid and existing.auto_capture_intent and not existing.number_display_pending:
            return redirect(checkout_url("automatic_confirmation", entry_id=existing.id))
        if existing.paid and not existing.auto_capture_intent:
            flash("This entry has already been confirmed.")
            return redirect(url_for("charity_page", slug=charity.slug))
        entry = existing
        name = entry.name
    else:
        pending = flow.get("pending_entry")
        if not pending or pending.get("slug") != charity.slug:
            flash("We could not find your details. Please start again.")
            return redirect(url_for("charity_page", slug=charity.slug))

        if pending.get("hold_checkout_id") != session_id:
            abort(403)

        if charity.show_in_past:
            if payment_intent["status"] == "requires_capture":
                try:
                    stripe.PaymentIntent.cancel(payment_intent["id"], stripe_account=acct)
                except stripe.StripeError:
                    app.logger.warning("Could not release an unused hold for an archived campaign")
            flow.pop("pending_entry", None)
            flash("This campaign has ended. No new entry was created.")
            return redirect(url_for("charity_page", slug=charity.slug))

        name = pending["name"]
        email = pending["email"]
        phone = pending["phone"]

        entry = None
        max_retries = 12

        for _ in range(max_retries):
            num = assign_number(charity)
            if not num:
                break

            entry = Entry(
                charity_id=charity.id,
                payment_ref=next_payment_ref(charity.id),
                name=name,
                email=email,
                phone=phone,
                number=num,
                earmark_arm=(pending.get("earmark_arm") or None),
                payment_intent_id=payment_intent["id"],
                auto_capture_intent=payment_intent["id"] if pending.get("hold_auto_capture") else None,
                number_display_pending=True,
                hold_amount_pence=int(payment_intent["amount"] or 0),
                stripe_account_id=acct,
            )
            db.session.add(entry)

            try:
                db.session.commit()
                flow["reveal_entry_id"] = entry.id

                refresh_campaign_status(charity)
                break

            except IntegrityError:
                db.session.rollback()
                if pending.get("hold_auto_capture"):
                    entry = Entry.query.filter_by(charity_id=charity.id,
                                                  auto_capture_intent=payment_intent["id"]).first()
                    if entry:
                        flow["reveal_entry_id"] = entry.id
                        break
                entry = None
                continue

        if not entry:
            refresh_campaign_status(charity)
            flash("Tickets are selling fast — please try again.")
            return redirect(url_for("charity_page", slug=charity.slug))

    ticks_block = build_hold_summary()

    # Keep only the entry reference for reveal and confirmation.
    flow.pop("pending_entry", None)
    if "checkout_attempt" in g:
        for key in ("skill_passed", "skill_options", "skill_slug", "skill_attempts", "multi_skill_progress"):
            flow.pop(key, None)

    step_current, step_total = flow_step_meta(charity, "reveal")

    # Show a page with their number and a 'Confirm & Pay' button
    body = """
     <div class="stack reveal-controls"><p id="reveal-instructions" class="muted center">Press the button to reveal your ticket number.</p><button id="reveal-btn" class="btn reveal-start" type="button">Get My Number</button><p id="reveal-status" class="muted center" role="status" style="display:none">Revealing your ticket number.</p>

""" + TICKET_WHEEL + """

     <div id="result" class="reveal-result stack" style="display:none">
       <div class="ticket-numbers center"><span class="ticket-number" id="ticket-num"></span></div><span id="ticket-val" hidden></span>
<div id="confirm-card" class="stack" style="display:none">

         """ + HOLD_SUMMARY_CARD + """

         <!-- Everything else stays in the main card (not inside secondary) -->
         <form method="post" action="{{ checkout_url('confirm_payment', slug=charity.slug, entry_id=entry.id) }}" data-safe-submit class="stack reveal-actions">

           {% if charity.optional_donation_enabled and not entry.auto_capture_intent %}
             <label style="display:flex; align-items:center; gap:10px; justify-content:center; flex-wrap:wrap;">
               <span>Donation amount (GBP)</span>
               <input
                 id="donation-amount"
                 name="amount_gbp"
                 type="number"
                 min="0"
                 step="1"
                 required
                 style="max-width:140px; width:140px; text-align:center;"
               >
             </label>
           {% else %}
             {# No optional donation UI — keep a hidden field so the form always submits cleanly #}
             <input type="hidden" id="donation-amount" name="amount_gbp" value="">
           {% endif %}

           {% if charity.optional_donation_enabled and not entry.auto_capture_intent %}
             <div id="match-nudge" class="card secondary" style="display:none; margin:12px auto 0; max-width:520px; padding:12px;">
               <div class="muted" style="margin:0; line-height:1.45;">
                 <div style="margin-bottom:6px;">
                   Most supporters choose to match their number in full.
                 </div>
                 <div>
                   <strong>&pound;<span id="match-amt"></span></strong> keeps your entry aligned with your number.
                 </div>
               </div>
             </div>
           {% endif %}

           {% if charity.optional_donation_enabled and not entry.auto_capture_intent %}
             <div class="row" style="gap:10px; flex-wrap:wrap; margin-top:10px;">
               <button type="button" class="pill" id="btn-default">
                 Use my number (£<span id="pay-amt-2"></span>)
               </button>
             </div>
           {% endif %}

           <button class="btn" type="submit">Continue to Confirmation</button>
         </form>
         {% if charity.continue_without_donating_enabled and not entry.auto_capture_intent %}        
           <div class="cluster center">
             <form method="post"
                   action="{{ checkout_url('continue_without_donating', entry_id=entry.id) }}"
                   data-safe-submit
                   style="margin:0;">
               <button
                 id="no-donation-btn"
                 class="link-button"
                 type="submit"
                 name="no_donation"
                 value="1"
               >
                 Continue without donating
               </button>
             </form>
           </div>
         {% endif %}
       </div>

            <script>
              (function(){
                const btn = document.getElementById("no-donation-btn");
                if (!btn) return;

                btn.addEventListener("click", function(){
                  const amt = document.getElementById("donation-amount");
                  if (amt){
                    amt.value = "0";
                    amt.required = false;
                  }
                });
              })();
            </script>

       <script>
       (function(){
         const amount = document.getElementById('donation-amount');
         if (amount.type === 'hidden') return;
         const ticketValue = document.getElementById('ticket-val');
         const holdAmount = document.getElementById('hold-amt');
         const matchNudge = document.getElementById('match-nudge');
         const showNudge = {{ 'true' if charity.free_entry_enabled else 'false' }};

         function updateDonation() {
           if (!amount.validity.valid) return;
           const donation = Number(amount.value);
           const ticket = Number(ticketValue.textContent);
           const releasePence = Math.max(0, Math.round(Number(holdAmount.textContent) * 100) - donation * 100);
           document.getElementById('pay-amt').textContent = donation;
           document.getElementById('release-amt').textContent = (releasePence / 100).toFixed(releasePence % 100 ? 2 : 0);
           if (showNudge) {
             document.getElementById('match-amt').textContent = ticket;
             matchNudge.style.display = donation < ticket ? 'block' : 'none';
           }
         }

         amount.addEventListener('input', updateDonation);
         document.getElementById('btn-default').addEventListener('click', () => {
           amount.value = ticketValue.textContent;
           updateDonation();
         });
       })();
       </script>
     </div>
   </div>

   <script>
   (function() {
     const btn = document.getElementById("reveal-btn");
     const zone = document.getElementById("wheel-zone");
     const wheel = document.getElementById("wheel");
     const result = document.getElementById("result");
     const nudgeNum = document.getElementById("nudge-num");
     const nudgeAmt = document.getElementById("nudge-amt");
     const amount = document.getElementById("donation-amount");
     const formatAmount = pence => (pence / 100).toFixed(pence % 100 ? 2 : 0);

     function spinTo(deg) {
       wheel.classList.remove("wheel-spinning");
       void wheel.offsetWidth;
       wheel.style.transition = "transform 3.2s cubic-bezier(0.12, 0.75, 0.18, 1)";
       wheel.style.transform = `rotate(${(360 * 7) + deg}deg)`;
     }

     function setText(id, value) {
       const el = document.getElementById(id);
       if (el) el.textContent = value;
     }

     function hideStatus() {
       const status = document.getElementById("reveal-status");
       if (status) status.style.display = "none";
     }

     function showStatus() {
       const status = document.getElementById("reveal-status");
       if (status) status.style.display = "block";
     }

     // If any core UI bits are missing, don't attach a broken handler
     if (!btn) return;
     if (!zone || !wheel) {
       console.error("Reveal UI missing:", { zone, wheel });
       return;
     }

     async function acknowledgeShownNumber() {
       await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
       const endpoint = {{ checkout_url('acknowledge_revealed_number', entry_id=entry.id)|tojson }};
       const options = {method: "POST", keepalive: true, headers: {"X-Reveal-Token": {{ reveal_token|tojson }}}};
       for (let attempt = 0; attempt < 3; attempt++) {
         try {
           const response = await fetch(endpoint, options);
           if (response.ok || response.status === 403 || response.status === 404) return;
         } catch {}
         await new Promise(resolve => setTimeout(resolve, 1000));
       }
     }

     let revealLocked = false;

     btn.addEventListener("click", async () => {
       // Prevent double-trigger
       if (revealLocked) return;
       revealLocked = true;

       // If already revealed, remove the button and ensure status is hidden
       const ticketNumEl = document.getElementById("ticket-num");
       if (ticketNumEl && ticketNumEl.textContent && ticketNumEl.textContent.trim() !== "") {
         btn.remove();
         hideStatus();
         return;
       }

       showStatus();
       document.getElementById("reveal-instructions").hidden = true;
       btn.style.display = "none";

       // Show spinner / wheel
       const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
       if (!reduced) zone.style.display = "block";
       wheel.style.transition = "none";
       wheel.style.transform = "rotate(0deg)";
       void wheel.offsetWidth;
       wheel.classList.add("wheel-spinning");

       let data = null;

       const controller = new AbortController();
       const timeoutMs = 12000;
       const t = setTimeout(() => controller.abort(), timeoutMs);

       try {
         const resp = await fetch({{ checkout_url('api_reveal_number', entry_id=entry.id)|tojson }}, {
           credentials: "same-origin",
           {% if entry.auto_capture_intent %}
           method: "POST",
           headers: {"X-Reveal-Token": {{ reveal_token|tojson }}},
           {% endif %}
           signal: controller.signal
         });

         data = await resp.json();
         if (!resp.ok || !data.ok) throw new Error(data.error || "Could not reveal number");

       } catch (e) {
         clearTimeout(t);

         wheel.classList.remove("wheel-spinning");
         zone.style.display = "none";
         hideStatus();
         revealLocked = false;
         btn.style.display = "";

         alert(e.name === "AbortError"
           ? "This is taking longer than expected. Please try again."
           : (e.message || "Could not reveal number.")
         );
         return;

       } finally {
         clearTimeout(t);
       }

       // Stop continuous spin and land
       wheel.classList.remove("wheel-spinning");
       const segments = 36;                 // keep in sync with wheel labels
       const step = 360 / segments;         // 10 degrees
       const base = (data.ticket_number * 23) % 360;

       // snap to nearest segment, then land in the middle of it
       const snapped = Math.round(base / step) * step;
       const landing = snapped + (step / 2);

       if (!reduced) requestAnimationFrame(() => spinTo(landing));

       // Reveal after landing finishes
       setTimeout(() => {
         try {
           zone.style.display = "none";
           hideStatus(); // ✅ this removes “Revealing your number” after success

           setText("ticket-num", data.ticket_number);
           setText("ticket-val", data.ticket_value);
           setText("hold-amt", formatAmount(data.hold_amount_pence));
           setText("pay-amt", data.ticket_value);
           setText("release-amt", formatAmount(Math.max(0, data.hold_amount_pence - data.ticket_value * 100)));
           setText("pay-amt-2", data.ticket_value);

           if (nudgeNum) nudgeNum.textContent = String(data.ticket_number);
           if (nudgeAmt) nudgeAmt.textContent = String(data.ticket_value);

           amount.value = String(data.ticket_value);
           if (amount.type !== "hidden") amount.max = String(data.hold_amount);

           if (result) result.style.display = "grid";
           acknowledgeShownNumber();

           const confirmCard = document.getElementById("confirm-card");
           if (confirmCard) confirmCard.style.display = "grid";
         } catch (err) {
           console.error("Reveal render failed:", err);
           zone.style.display = "none";
           hideStatus();
           revealLocked = false;
           btn.style.display = "";
         }
       }, reduced ? 0 : 3400);
     });
   })();
   </script>
   """
    return render(
        body,
        charity=charity,
        entry=entry,
        reveal_token=flow.setdefault(f"auto_reveal_{entry.id}", uuid4().hex),
        name=name,
        ticks_block=ticks_block,
        step_current=step_current,
        flow_progress_pct=flow_progress_pct(charity, "reveal"),
        step_total=step_total,
        title="Hold Confirmed",
    )

@app.route("/<slug>/success")
def success(slug):
    flow = checkout_state()
    charity = get_charity_or_404(slug)
    session_id = request.args.get("session_id")
    pending = flow.get("pending_entry") or {}
    token = pending.get("checkout_token") or flow.get("confirmed_fixed_checkout")
    reservation = db.session.get(FixedCheckout, token) if token else None
    if (not session_id or not reservation or not reservation.entry
            or reservation.entry.charity_id != charity.id):
        flash("This confirmation is unavailable.", "confirmation_help")
        return redirect(url_for("charity_page", slug=charity.slug))

    acct = reservation.stripe_account_id
    try:
        checkout_session = stripe.checkout.Session.retrieve(
            session_id, expand=["payment_intent.latest_charge"], stripe_account=acct,
        )
    except stripe.StripeError:
        flash("We could not verify your payment yet. Please refresh to retry.")
        return redirect(url_for("charity_page", slug=charity.slug))

    metadata = stripe_field(checkout_session, "metadata")
    if stripe_field(metadata, "reservation_token") != token:
        abort(403)
    payment_intent = stripe_field(checkout_session, "payment_intent")
    entry = reconcile_fixed_checkout(reservation, acct, payment_intent)
    if not entry:
        flash("Payment is not yet confirmed.", "confirmation_help")
        return redirect(url_for("charity_page", slug=charity.slug))
    flow["confirmed_fixed_checkout"] = token
    flow["single_reveal_started"] = entry.id

    receipt_url = payment_receipt_url(payment_intent, acct)

    paid_pence = int((payment_intent["amount_received"] if "amount_received" in payment_intent else payment_intent["amount"]) or 0)
    pounds, pence = divmod(paid_pence, 100)
    paid_gbp = f"{pounds}.{pence:02d}"

    ticks_block_final = build_ticks_block([
        f"Paid <strong>&pound;{paid_gbp}</strong> to <strong>{charity.name}</strong>",
        "Your entry has been confirmed",
    ], wrap_card=False)

    step_current, step_total = flow_step_meta(charity, "confirmed")

    # ✅ Clear flow session so it cannot be reused
    flow.pop("pending_entry", None)
    flow.pop("skill_passed", None)
    flow.pop("skill_options", None)
    flow.pop("skill_slug", None)
    flow.pop("skill_attempts", None)
    flow.pop("reveal_entry_id", None)

    body = FIXED_CONFIRMATION

    return render(
        body,
        charity=charity,
        entry=entry,
        receipt_url=receipt_url,
        paid_gbp=paid_gbp,
        fixed_ticket_price=f"£{display_amount_pounds(reservation.amount_pence)}",
        reveal_token=flow.setdefault(f"auto_reveal_{entry.id}", uuid4().hex),
        ticks_block_final=ticks_block_final,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "confirmed"),
        title=f"{charity.name} – Thank you",
    )

@app.route("/api/reveal-number/<int:entry_id>", methods=["GET", "POST"])
def api_reveal_number(entry_id):
    flow = checkout_state()
    # Only allow reveal for the entry created in THIS browser session
    if flow.get("reveal_entry_id") != entry_id:
        return jsonify({"ok": False, "error": "Not authorised"}), 403

    # The number is already stored, so a retry can return the same number.
    e = Entry.query.get_or_404(entry_id)
    if e.auto_capture_intent:
        if request.method != "POST":
            abort(405)
        token = flow.get(f"auto_reveal_{e.id}", "")
        supplied = request.headers.get("X-Reveal-Token", "")
        if not token or not compare_digest(supplied.encode(), token.encode()):
            abort(403)
        try:
            if not capture_revealed_number(e):
                return jsonify(ok=False, error="The charge could not be verified. Try again or contact us."), 409
        except stripe.StripeError as error:
            app.logger.warning(
                "Automatic capture failed for entry %s: HTTP %s, Stripe code %s, request %s",
                e.id, error.http_status, error.code, error.request_id,
            )
            return jsonify(ok=False, error="The charge could not be verified. Try again or contact us."), 503

    flow["single_reveal_started"] = entry_id
    return jsonify({
        "ok": True,
        "ticket_number": int(e.number),
        "ticket_value": int(e.number),
        "hold_amount": int((e.hold_amount_pence or HOLD_AMOUNT_PENCE) // 100),
        "hold_amount_pence": int(e.hold_amount_pence or HOLD_AMOUNT_PENCE),
    })

@app.post("/api/reveal-number/<int:entry_id>/shown")
def acknowledge_revealed_number(entry_id):
    flow = checkout_state()
    token = flow.get(f"auto_reveal_{entry_id}", "")
    supplied = request.headers.get("X-Reveal-Token", "")
    if (flow.get("single_reveal_started") != entry_id or not token
            or not compare_digest(supplied.encode(), token.encode())):
        abort(403)
    entry = db.session.get(Entry, entry_id)
    if not entry:
        abort(404)
    if entry.number_display_pending:
        entry.number_display_pending = False
        db.session.commit()
    release_queued_reveal_receipts(entry)
    return ("", 204)


def record_automatic_capture(entry, payment):
    amount = entry.number * 100
    if (stripe_field(payment, "id") != entry.auto_capture_intent
            or stripe_field(payment, "currency") != "gbp"
            or stripe_field(payment, "status") != "succeeded"
            or stripe_field(payment, "amount_received") != amount):
        return False
    entry.paid = True
    entry.paid_at = entry.paid_at or datetime.utcnow()
    entry.donation_amount_pence = amount
    entry.receipt_url = expanded_receipt_url(payment) or entry.receipt_url
    db.session.commit()
    return True


def capture_revealed_number(entry):
    amount = entry.number * 100
    if not 0 < amount <= (entry.hold_amount_pence or 0):
        return False
    if entry.paid and entry.donation_amount_pence == amount:
        return True
    account = entry.stripe_account_id or ""
    if not account.startswith("acct_"):
        return False
    payment = stripe.PaymentIntent.retrieve(
        entry.auto_capture_intent, expand=["latest_charge"], stripe_account=account,
    )
    if (stripe_field(payment, "id") != entry.auto_capture_intent
            or stripe_field(payment, "currency") != "gbp"):
        return False
    if stripe_field(payment, "status") == "requires_capture":
        if (stripe_field(payment, "amount_capturable") or 0) < amount:
            return False
        # This is a single partial capture. Stripe releases the remainder by default.
        capture_options = {
            "amount_to_capture": amount,
            "stripe_account": account,
            "idempotency_key": f"reveal-{entry.auto_capture_intent}",
        }
        try:
            payment = stripe.PaymentIntent.capture(
                entry.auto_capture_intent, expand=["latest_charge"], **capture_options,
            )
        except stripe.IdempotencyError:
            # Older retries may have recorded the request without an expansion.
            payment = stripe.PaymentIntent.capture(entry.auto_capture_intent, **capture_options)
    return record_automatic_capture(entry, payment)


@app.get("/entry/<int:entry_id>/confirmation")
def automatic_confirmation(entry_id):
    flow = checkout_state()
    if flow.get("reveal_entry_id") != entry_id:
        abort(403)
    entry = Entry.query.get_or_404(entry_id)
    if not entry.auto_capture_intent or not entry.paid or entry.donation_amount_pence != entry.number * 100:
        abort(409)
    if not entry.receipt_url:
        try:
            charges = stripe.Charge.list(payment_intent=entry.auto_capture_intent, limit=1,
                                         stripe_account=entry.stripe_account_id)
            if charges.data:
                entry.receipt_url = getattr(charges.data[0], "receipt_url", None)
                db.session.commit()
        except stripe.StripeError:
            app.logger.warning("Receipt link unavailable for entry %s", entry.id)
    return render_donation_confirmation(entry, entry.charity, entry.receipt_url)


@app.route("/confirm-payment/<int:entry_id>", methods=["POST"])
def confirm_payment(entry_id):
    flow = checkout_state()
    """
    Called when user clicks 'Confirm & Donate' after their number is assigned.

    - Captures part of the original PaymentIntent (the hold),
      equal to the raffle number in GBP.
    - The rest of the authorised amount is released by the bank.
    - Then fetches the related Charge from Stripe to get a receipt_url.
    """
    if flow.get("reveal_entry_id") != entry_id:
        abort(403)

    entry = Entry.query.get_or_404(entry_id)
    charity = Charity.query.get_or_404(entry.charity_id)
    if entry.auto_capture_intent:
        return redirect(checkout_url("automatic_confirmation", entry_id=entry.id))
    held = int(entry.hold_amount_pence or 0)
    optional_ok = bool(getattr(charity, "optional_donation_enabled", False))
    no_donation_req = (request.form.get("no_donation") == "1")
    no_donation_enabled = bool(getattr(charity, "continue_without_donating_enabled", False))
    allow_zero = optional_ok or (no_donation_enabled and no_donation_req)


    acct = (getattr(entry, "stripe_account_id", None) or getattr(charity, "stripe_account_id", None) or "").strip()
    if not acct.startswith("acct_"):
        flash("This donation cannot be processed because the charity payout account is missing.")
        return redirect(url_for("charity_page", slug=charity.slug))

    if entry.paid:
        flash("This entry is already marked as paid. Thank you!")
        return redirect(url_for("charity_page", slug=charity.slug))

    if not entry.payment_intent_id:
        flash("We could not find the original card authorisation. Please try again.")
        return redirect(url_for("charity_page", slug=charity.slug))

    raw = None

    if allow_zero and no_donation_req:
        amount_gbp = 0

    elif not optional_ok:
        # Fixed donation = ticket number
        amount_gbp = int(entry.number or 0)

    else:
        # Optional donation enabled -> user supplies amount
        raw = (request.form.get("amount_gbp", "") or "").strip()
        try:
            amount_gbp = int(raw)
        except ValueError:
            amount_gbp = -1

    amount_pence = amount_gbp * 100
    if (not allow_zero) and amount_gbp < 1:
        flash("This campaign requires a minimum donation of £1.")
        return redirect(checkout_url("hold_success", slug=charity.slug))

    held_pence = int(entry.hold_amount_pence or HOLD_AMOUNT_PENCE or 0)

    max_gbp = int((entry.hold_amount_pence or 0) // 100)
    if amount_gbp > max_gbp:
        flash(f"Donation cannot exceed £{max_gbp}.")
        return redirect(checkout_url("hold_success", slug=charity.slug))

    # Basic safety checks: positive and within the held amount
    held = int(entry.hold_amount_pence or 0)
    if held <= 0:
        held = HOLD_AMOUNT_PENCE  # fallback

    if amount_pence < 0 or amount_pence > held:
        app.logger.error(f"Invalid amount_to_capture for entry {entry.id}: {amount_pence} (held={held})")
        flash("Please enter a valid amount (0 or more).")
        return redirect(checkout_url("hold_success", slug=charity.slug))
    # If £0 donation (only allowed when optional donations are enabled),
    # cancel the PaymentIntent to release the authorisation
    if allow_zero and amount_pence == 0:
        try:
            stripe.PaymentIntent.cancel(
                entry.payment_intent_id,
                stripe_account=acct,  # IMPORTANT: this PaymentIntent lives on the connected account
            )
            entry.paid = True
            entry.paid_at = datetime.utcnow()
            entry.donation_amount_pence = 0
            db.session.commit()
            flash("Entry confirmed with no donation. Thank you!")
            return redirect(url_for("charity_page", slug=charity.slug))
        except Exception as e:
            app.logger.exception(e)
            flash("We couldn't release the hold automatically. Please contact support.")
            return redirect(url_for("charity_page", slug=charity.slug))

    # 1) Capture from the original hold       
    try:
        # Current Checkout sessions set the receipt email when the hold is created.
        if not entry.stripe_account_id:
            stripe.PaymentIntent.modify(
                entry.payment_intent_id, receipt_email=(entry.email or None), stripe_account=acct,
            )

        captured_pi = stripe.PaymentIntent.capture(
            entry.payment_intent_id,
            amount_to_capture=amount_pence,
            expand=["latest_charge"],
            stripe_account=acct,
        )

    except Exception as e:
        app.logger.error(
            f"Error capturing PaymentIntent {entry.payment_intent_id}: {e}"
        )
        flash(
            "We authorised your card but could not complete the charge. "
            "Please contact us or try again."
        )
        return redirect(url_for("charity_page", slug=charity.slug))

    receipt_url = payment_receipt_url(captured_pi, acct)

    # 3) Mark entry as paid in your DB
    entry.donation_amount_pence = amount_pence
    entry.paid = True
    entry.paid_at = datetime.utcnow()
    db.session.commit()

    return render_donation_confirmation(entry, charity, receipt_url)


def render_donation_confirmation(entry, charity, receipt_url, *, ticket_order=None, ticket_numbers=None):
    if ticket_order:
        amount_pence = ticket_order.capture_pence or 0
        held_pence = ticket_order.unit_pence * ticket_order.quantity
    else:
        amount_pence = entry.donation_amount_pence or 0
        held_pence = entry.hold_amount_pence or HOLD_AMOUNT_PENCE
    paid_gbp = display_amount_pounds(amount_pence)
    held_gbp = display_amount_pounds(held_pence)
    released_gbp = display_amount_pounds(max(0, held_pence - amount_pence))
    ticks_block_final = build_ticks_block([
        f"Paid <strong>&pound;{paid_gbp}</strong> to <strong>{charity.name}</strong>",
        f"<strong>&pound;{held_gbp}</strong> was temporarily held",
        f"<strong>&pound;{released_gbp}</strong> will be released",
    ], wrap_card=False)

    step_current, step_total = flow_step_meta(charity, "confirmed")
   
    body = """
    <p class="center confirmation-thanks">{{ charity.name }} appreciates your {{ "donation" if paid_gbp|float > 0 else "support" }}. Thank you!</p>
    {% set shown_numbers = ticket_numbers or ([entry.number] if entry and entry.number is not none else []) %}
    {% if shown_numbers %}
    <h3 class="center">Your ticket {{ "number" if shown_numbers|length == 1 else "numbers" }}</h3>
    <div class="ticket-numbers center">{% for number in shown_numbers %}<span class="ticket-number">{{ number }}</span>{% endfor %}</div>
    {% endif %}
    <dl class="summary-list checkout-facts"><dt>Donated</dt><dd>£{{ paid_gbp }}</dd><dt>Held</dt><dd>£{{ held_gbp }}</dd><dt>Released</dt><dd>£{{ released_gbp }}</dd></dl>
    {% if receipt_url %}<div class="cluster center confirmation-receipt"><a href="{{ receipt_url }}" target="_blank" rel="noopener">View Receipt</a></div>{% endif %}
    <div class="cluster center confirmation-links">
      <a class="btn alt" href="{{ url_for('home') }}">Back to Homepage</a>
      <a class="btn" href="{{ url_for('charity_page', slug=charity.slug) }}">Back to {{ charity.name }}</a>
    </div>
    """ + CONFIRMATION_CONFETTI
    return render(
        body,
        charity=charity,
        entry=entry,
        receipt_url=receipt_url,
        paid_gbp=paid_gbp,
        held_gbp=held_gbp,
        released_gbp=released_gbp,
        ticket_numbers=ticket_numbers,
        ticks_block_final=ticks_block_final,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "confirmed"),
        title=f"{charity.name} – Thank you",
    )
@app.get("/no-donation-done/<int:entry_id>")
def no_donation_done(entry_id):
    entry = Entry.query.get_or_404(entry_id)
    charity = Charity.query.get_or_404(entry.charity_id)

    body = """
    <div class="hero">
      <h1>Thank you — you're all set</h1>
      <p class="muted">Your temporary hold will be returned to you.</p>
    </div>
    """ + CONFIRMATION_CONFETTI

    step_current, step_total = flow_step_meta(charity, "confirmed")
    return render(
        body,
        charity=charity,
        entry=entry,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "confirmed"),
        title=f"{charity.name} – Thank you",
    )

@app.route("/entry/<int:entry_id>/continue-without-donating", methods=["POST"])
def continue_without_donating(entry_id):
    flow = checkout_state()
    if flow.get("reveal_entry_id") != entry_id:
        abort(403)

    entry = Entry.query.get_or_404(entry_id)
    if entry.auto_capture_intent:
        abort(409)
    charity = Charity.query.get_or_404(entry.charity_id)

    
    if not getattr(charity, "continue_without_donating_enabled", False):
        flash("This option is not available for this campaign.")
        return redirect(url_for("charity_page", slug=charity.slug))

    # Connected account (where the PaymentIntent lives)
    acct = (getattr(entry, "stripe_account_id", None) or getattr(charity, "stripe_account_id", None) or "").strip()
    if not acct.startswith("acct_"):
        flash("Payment configuration is missing. Please contact support.")
        return redirect(checkout_url("hold_success", slug=charity.slug))

    # If already marked paid, just show the final page
    if getattr(entry, "paid", False):
        step_current, step_total = flow_step_meta(charity, "confirmed")
        body = """
        <div class="hero">
          <h1>Thank you — you’re all set</h1>
          <p class="muted" style="margin-top:10px;line-height:1.5;">
            Your card hold will be returned to you.
          </p>
        </div>
        """ + CONFIRMATION_CONFETTI
        return render(
            body,
            charity=charity,
            entry=entry,
            step_current=step_current,
            step_total=step_total,
            flow_progress_pct=flow_progress_pct(charity, "confirmed"),
        )

    try:
        # Cancel releases the authorisation (manual capture PI)
        stripe.PaymentIntent.cancel(
            entry.payment_intent_id,
            stripe_account=acct,
        )

        entry.donation_amount_pence = 0
        entry.paid = True
        entry.paid_at = datetime.utcnow()
        db.session.commit()

    except Exception as e:
        app.logger.exception(e)
        flash("We couldn't release the hold automatically. Please contact support.")
        return redirect(checkout_url("hold_success", slug=charity.slug))

    step_current, step_total = flow_step_meta(charity, "confirmed")
    body = """
    <div class="hero">
      <h1>Thank you — you’re all set</h1>
      <p class="muted" style="margin-top:10px;line-height:1.5;">
        Your card hold will be returned to you.
      </p>
    </div>
    """ + CONFIRMATION_CONFETTI
    return render(
        body,
        charity=charity,
        entry=entry,
        step_current=step_current,
        step_total=step_total,
        flow_progress_pct=flow_progress_pct(charity, "confirmed"),
    )

@app.route("/stripe/webhook", methods=["POST"])
def stripe_webhook():
    secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        app.logger.error("Stripe webhook signing secret is missing")
        return ("Webhook unavailable", 503)
    try:
        event = stripe.Webhook.construct_event(
            request.data, request.headers.get("Stripe-Signature", ""), secret
        )
    except (ValueError, stripe.SignatureVerificationError):
        return ("Bad webhook signature", 400)

    kind = event["type"]
    if kind not in ("payment_intent.succeeded", "payment_intent.canceled", "checkout.session.expired"):
        return ("OK", 200)

    account = stripe_field(event, "account")
    intent = event["data"]["object"]
    intent_id = intent["id"]
    if not account:
        return ("OK", 200)
    metadata = stripe_field(intent, "metadata")
    token = stripe_field(metadata, "reservation_token")
    try:
        order_token = stripe_field(metadata, "multi_order_token")
        if order_token:
            handle_ticket_order_event(kind, account, intent, order_token)
            return ("OK", 200)
        if kind == "payment_intent.canceled":
            return ("OK", 200)
        if token:
            reservation = db.session.get(FixedCheckout, token)
            if not reservation or reservation.stripe_account_id != account:
                return ("OK", 200)
            if kind == "checkout.session.expired":
                if stripe_field(intent, "status") == "expired" and stripe_field(intent, "payment_status") == "unpaid":
                    entry = Entry.query.filter_by(
                        id=reservation.entry_id, payment_intent_id=f"pending:{token}", paid=False
                    ).with_for_update().first()
                    if entry:
                        # Keep the token so retrying an expired Checkout cannot reserve again.
                        reservation.entry = None
                        db.session.flush()
                        db.session.delete(entry)
                    db.session.commit()
            else:
                paid_entry = reconcile_fixed_checkout(reservation, account, intent)
                if not paid_entry:
                    app.logger.error("Could not reconcile fixed checkout for a verified Stripe event")
                    return ("Payment reconciliation failed", 500)
                send_automatic_entrant_receipt(paid_entry, account, intent)
                send_charity_receipt(paid_entry.charity, [paid_entry.number], account, intent, entrant=paid_entry)
            return ("OK", 200)
        if kind != "payment_intent.succeeded":
            return ("OK", 200)
        matches = Entry.query.filter_by(payment_intent_id=intent_id).all()
        matches = [
            entry for entry in matches
            if (entry.stripe_account_id or entry.charity.stripe_account_id) == account
        ]
        if len(matches) != 1:
            return ("OK", 200)

        entry = matches[0]
        if entry.auto_capture_intent:
            if not record_automatic_capture(entry, intent):
                return ("Payment reconciliation failed", 500)
        else:
            if not entry.paid:
                entry.paid = True
                entry.paid_at = datetime.utcnow()
            entry.donation_amount_pence = stripe_field(intent, "amount_received")
            db.session.commit()
        send_automatic_entrant_receipt(entry, account, intent)
        send_charity_receipt(entry.charity, [entry.number], account, intent, entrant=entry)
    except Exception:
        db.session.rollback()
        app.logger.exception("Could not reconcile Stripe payment")
        return ("Payment reconciliation failed", 500)

    return ("OK", 200)


CHARITY_RECEIPT_HEADER = "GetMyNumber\n\n"


def charity_receipt_html(body, *, include_support=False, campaign_logo_url=None, campaign_name=""):
    paragraphs = "".join(
        '<p style="margin:0 0 16px;line-height:1.55;">'
        + "<br>".join(escape(line) for line in block.splitlines())
        + "</p>"
        for block in body.split("\n\n")
    )
    campaign_header = ""
    if campaign_name:
        campaign_logo_cell = ""
        if campaign_logo_url:
            campaign_logo_cell = (
                '<td valign="middle" style="padding-right:10px;">'
                f'<img src="{escape(campaign_logo_url, quote=True)}" alt="" width="52"'
                ' style="width:52px;height:auto;display:block;"></td>'
            )
        campaign_header = (
            '<tr><td align="center" style="padding:0 0 22px;">'
            '<table role="presentation" align="center" cellspacing="0" cellpadding="0" border="0">'
            f'<tr>{campaign_logo_cell}<td valign="middle"'
            ' style="font-size:18px;font-weight:700;line-height:1.3;overflow-wrap:anywhere;">'
            f'{escape(campaign_name)}</td></tr></table></td></tr>'
        )
    if include_support:
        address = escape(CONTACT_EMAIL, quote=True)
        paragraphs += (
            '<p style="border-top:1px solid #dce9e8;padding-top:16px;font-size:14px;line-height:1.55;">'
            f'GetMyNumber support: <a href="mailto:{address}" style="color:#00796f;">{address}</a></p>'
        )
    return f"""
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
      <tr><td align="center" style="padding:24px 12px;color:#12313d;font-family:Arial,Helvetica,sans-serif;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
               style="max-width:540px;">
          <tr><td align="center" style="padding:0 0 24px;font-size:24px;font-weight:900;letter-spacing:-0.45px;">
            Get<span style="color:#00b8a9;">My</span>Number
          </td></tr>
          {campaign_header}<tr><td align="left" style="font-size:16px;">{paragraphs}</td></tr>
        </table>
      </td></tr>
    </table>
    """


def send_charity_receipt(charity, ticket_numbers, account, intent, *, entrant):
    if stripe_field(intent, "status") != "succeeded" or stripe_field(intent, "currency") != "gbp":
        return
    amount = stripe_field(intent, "amount_received") or 0
    if amount <= 0:
        return
    intent_id = intent["id"]
    key = (intent_id, account)
    receipt = db.session.get(CharityReceipt, key)
    if not receipt:
        if not charity.charity_receipt_enabled or not charity.charity_receipt_email:
            return
        numbers = ", ".join(map(str, ticket_numbers))
        receipt = CharityReceipt(
            payment_intent_id=intent_id, stripe_account_id=account,
            recipient=charity.charity_receipt_email, subject=f"Payment confirmation · {charity.name}",
            message=(
                CHARITY_RECEIPT_HEADER
                + f"Campaign: {charity.name}\nAmount paid: £{format_pounds(amount)}\n"
                + f"Ticket numbers: {numbers}\n\n"
                + f"Name: {getattr(entrant, 'name', None) or 'Not provided'}\n"
                + f"Email: {getattr(entrant, 'email', None) or 'Not provided'}\n"
                + f"Phone: {getattr(entrant, 'phone', None) or 'Not provided'}"
            ),
        )
        db.session.add(receipt)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            receipt = db.session.get(CharityReceipt, key)
            if receipt is None:
                raise
    deliver_charity_receipt_if_revealed(entrant, receipt)


def receipt_numbers_pending(entry):
    pending = Entry.query.filter_by(number_display_pending=True)
    pending = (pending.filter_by(ticket_order_token=entry.ticket_order_token) if entry.ticket_order_token
               else pending.filter_by(id=entry.id))
    return pending.first() is not None


def release_queued_reveal_receipts(entry):
    if not entry or not entry.paid or not entry.payment_intent_id:
        return
    account = entry.stripe_account_id or entry.charity.stripe_account_id
    if not account:
        return
    key = (entry.payment_intent_id, account)
    for model, deliver in (
        (EntrantReceipt, deliver_entrant_receipt),
        (CharityReceipt, deliver_charity_receipt_if_revealed),
    ):
        receipt = db.session.get(model, key)
        if receipt:
            try:
                deliver(entry, receipt)
            except (OSError, ValueError):
                app.logger.warning("%s delivery failed after reveal", model.__name__)


def deliver_charity_receipt_if_revealed(entry, receipt):
    if not entry or receipt.sent_at is not None or receipt_numbers_pending(entry):
        return
    account, intent_id = receipt.stripe_account_id, receipt.payment_intent_id
    delivery_key = sha256(f"{account}:{intent_id}".encode()).hexdigest()
    payload = {"to": [receipt.recipient], "subject": receipt.subject, "text": receipt.message}
    # Keep the original payload for retries of receipts created before the HTML template.
    if receipt.message.startswith(CHARITY_RECEIPT_HEADER):
        payload["html"] = charity_receipt_html(receipt.message.removeprefix(CHARITY_RECEIPT_HEADER))
    send_site_email(payload, f"charity-receipt-{delivery_key}")
    receipt.sent_at = datetime.utcnow()
    db.session.commit()


def receipt_payment_available(entry):
    return (
        gmn_receipts_enabled()
        and entry.paid
        and (entry.ticket_order_token or (entry.donation_amount_pence or 0) > 0)
        and (entry.payment_intent_id or "").startswith("pi_")
    )


def receipt_recipient(entry, intent):
    if stripe_field(intent, "livemode") is not live_stripe_mode():
        return None
    recipient = (stripe_field(intent, "receipt_email") or "").strip()
    if live_stripe_mode():
        return recipient if recipient and recipient.casefold() == (entry.email or "").strip().casefold() else None
    permitted = {
        address.strip().lower()
        for address in os.getenv("STAGING_RECEIPT_TEST_EMAILS", CONTACT_EMAIL).split(",")
    }
    return recipient if recipient and recipient.lower() in permitted else None


def campaign_image_source(data):
    return re.fullmatch(r"data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/=\s]+)", data or "")


def receipt_logo_source(charity):
    return campaign_image_source(charity.logo_data or (KEHILLA_LOGO_DATA_URI if charity.slug == "thekehilla" else ""))


@app.template_global()
def campaign_artwork_url(slug, data, endpoint):
    if not campaign_image_source(data):
        return data
    version = sha256(data.encode("utf-8")).hexdigest()[:16]
    return url_for(endpoint, slug=slug, v=version)


def campaign_image_response(source):
    if not source:
        abort(404)
    mime_type, encoded = source.groups()
    try:
        raw = base64.b64decode("".join(encoded.split()), validate=True)
    except ValueError:
        abort(404)
    return send_file(io.BytesIO(raw), mimetype=mime_type, max_age=3600, etag=sha256(raw).hexdigest())


@app.get("/campaign-logo/<slug>")
def campaign_receipt_logo(slug):
    return campaign_image_response(receipt_logo_source(get_charity_or_404(slug)))


@app.get("/campaign-poster/<slug>")
def campaign_poster_asset(slug):
    charity = get_charity_or_404(slug)
    response = campaign_image_response(campaign_image_source(charity.poster_data))
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response


def entrant_receipt_payload(entry, intent, recipient, *, order=None):
    tickets = json.loads(order.numbers_json) if order else [entry.number]
    label = "Ticket numbers" if len(tickets) > 1 else "Ticket number"
    amount = stripe_field(intent, "amount_received")
    charity = entry.charity
    message = charity.entrant_receipt_message or f"Thank you for supporting {charity.name}."
    logo_url = None
    if receipt_logo_source(charity):
        logo_url = url_for("campaign_receipt_logo", slug=charity.slug, _external=True, _scheme="https")
    body = (
        f"Amount paid: £{format_pounds(amount)}\n"
        f"{label}: {', '.join(str(number) for number in tickets)}"
    )
    mode_label = "" if live_stripe_mode() else "test "
    heading = "Payment receipt" if live_stripe_mode() else "Test payment receipt"
    return {
        "to": [recipient],
        "subject": f"GetMyNumber {mode_label}receipt · {entry.charity.name}",
        "text": (f"GetMyNumber\n{charity.name}\n\n{heading}\n\n{message}\n\n"
                 f"{body}\n\nGetMyNumber support: {CONTACT_EMAIL}"),
        "html": charity_receipt_html(f"{heading}\n\n{message}\n\n{body}", include_support=True,
                                    campaign_logo_url=logo_url, campaign_name=charity.name),
    }


def send_automatic_entrant_receipt(entry, account, intent, *, order=None):
    if not receipt_payment_available(entry) or stripe_field(intent, "status") != "succeeded":
        return
    if stripe_field(intent, "currency") != "gbp" or (stripe_field(intent, "amount_received") or 0) <= 0:
        return
    recipient = receipt_recipient(entry, intent)
    if not recipient:
        return
    intent_id = intent["id"]
    key = (intent_id, account)
    record = db.session.get(EntrantReceipt, key)
    if record is None:
        record = EntrantReceipt(
            payment_intent_id=intent_id, stripe_account_id=account,
            payload=json.dumps(entrant_receipt_payload(entry, intent, recipient, order=order)),
        )
        db.session.add(record)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            record = db.session.get(EntrantReceipt, key)
            if record is None:
                raise
    deliver_entrant_receipt(entry, record)


def deliver_entrant_receipt(entry, record):
    if record.sent_at is not None or (entry.ticket_order_token and receipt_numbers_pending(entry)):
        return
    account, intent_id = record.stripe_account_id, record.payment_intent_id
    delivery_key = sha256(f"{account}:{intent_id}".encode()).hexdigest()
    send_site_email(json.loads(record.payload), f"entrant-receipt-{delivery_key}")
    record.sent_at = datetime.utcnow()
    db.session.commit()


@app.route("/<slug>/donation-success")
def donation_success(slug):
    charity = get_charity_or_404(slug)

    charity_logo = getattr(charity, "logo_data", None) 

    if session.get("last_slug") != charity.slug or "last_num" not in session:
        return redirect(url_for("charity_page", slug=charity.slug))
    num = session.get("last_num"); name = session.get("last_name", "Friend")

    body = """
    <div class="hero">
      <h1>Thank you{{ ", %s" % name if name else "" }} 🎉</h1>
      <p>Your raffle number for <strong>{{ charity.name }}</strong> is:</p>
      <h2 style="margin:10px 0;"><span class="badge" style="font-size:22px">{{ num }}</span></h2>
      <p class="muted">Please donate <strong>£{{ num }}</strong> to complete your entry.</p>
      <div class="row" style="margin-top:12px">
        <a class="btn" href="{{ charity.donation_url }}" target="_blank" rel="noopener">Go to donation page</a>
        <button class="pill" onclick="navigator.clipboard.writeText('{{ num }}').then(()=>alert('Amount copied to clipboard'))">Copy amount ({{ num }})</button>
      </div>
    </div>
    """
    step_current, step_total = flow_step_meta(charity, "confirmed")
    return render(body, charity=charity, num=num, name=name, title=charity.name,
                  step_current=step_current, step_total=step_total,
                  flow_progress_pct=flow_progress_pct(charity, "confirmed"))

# ====== ADMIN (env guarded) ===================================================

@app.route("/admin/charities", methods=["GET","POST"])
def admin_charities():
    admin_user = os.getenv("ADMIN_USERNAME", "")
    admin_pw   = os.getenv("ADMIN_PASSWORD", "")
    ok = session.get("admin_ok", False)
    last_login = session.get("admin_login_time")
    msg = None

    # Expire admin session if it's older than permanent_session_lifetime
    if last_login:
        try:
            if datetime.utcnow() - datetime.fromisoformat(last_login) > app.permanent_session_lifetime:
                session.clear()
                ok = False
                flash("Session expired. Please log in again.")
        except Exception:
            session.clear()
            ok = False

    if request.method == "POST":
        if not ok:
            # Handle admin login
            submitted_user = request.form.get("username", "")
            submitted_pw   = request.form.get("password", "")

            # If you have env vars set, use those; otherwise fall back to "admin"/"admin"
            if not admin_user or not admin_pw:
                msg = "Admin login is not configured. Please set ADMIN_USERNAME and ADMIN_PASSWORD."
            else:
                effective_user = admin_user
                effective_pw   = admin_pw

                if submitted_user == effective_user and submitted_pw == effective_pw:
                    session.permanent = True
                    session["admin_ok"] = True
                    session["admin_login_time"] = datetime.utcnow().isoformat()
                    ok = True
                    flash("Logged in successfully.")
                else:
                    msg = "Invalid username or password."

        else:
            # Already logged in – handle creating/saving a charity
            slug = request.form.get("slug", "").strip().lower()
            name = request.form.get("name", "").strip()
            url  = request.form.get("donation_url", "").strip()
            try:
                maxn = int(request.form.get("max_number", "500") or 500)
            except ValueError:
                maxn = 500

            # New: optional draw date/time
            draw_at = None
            draw_raw = request.form.get("draw_at", "").strip()
            if draw_raw:
                try:
                    draw_at = datetime.fromisoformat(draw_raw)
                except ValueError:
                    msg = "Invalid draw date/time."

            # Delete assets (if requested) — use 'existing' once fetched below
            remove_logo_requested = (request.form.get("remove_logo") == "1")
            remove_poster_requested = (request.form.get("remove_poster") == "1")
            logo_data = None
            f = request.files.get("logo_file")
            if f and f.filename:
                raw = f.read()
                if raw:
                    mime = f.mimetype or "image/png"
                    b64 = base64.b64encode(raw).decode("ascii")
                    logo_data = f"data:{mime};base64,{b64}"

            poster_data = None
            pf = request.files.get("poster_file")
            if pf and pf.filename:
                raw = pf.read()
                if raw:
                    mime = pf.mimetype or "image/png"
                    b64 = base64.b64encode(raw).decode("ascii")
                    poster_data = f"data:{mime};base64,{b64}"

            tile_about = (request.form.get("tile_about") or "").strip()

            raw_prizes = (request.form.get("prizes") or "").strip()
            prizes_list = _parse_prizes(raw_prizes)
            prizes_json = json.dumps(prizes_list) if prizes_list else None

            if not slug or not name or not url:
                msg = "All fields are required."
            elif slug == "past-campaigns":
                msg = "Choose a different campaign slug. Past Campaigns is a site page."
            else:
                existing = Charity.query.filter_by(slug=slug).first()
                if existing:
                    if remove_logo_requested:
                        existing.logo_data = None
                    if remove_poster_requested:
                        existing.poster_data = None
                    existing.name = name
                    existing.donation_url = url
                    existing.max_number = maxn
                    existing.draw_at = draw_at
                    fixed_on = (request.form.get("fixed_price_enabled") == "1")

                    fixed_price_raw = request.form.get("fixed_ticket_price_gbp")

                    existing.fixed_price_enabled = fixed_on
                    existing.fixed_ticket_price_pence = price_to_pence(fixed_price_raw, existing.fixed_ticket_price_pence or 0)
                    if logo_data:
                        existing.logo_data = logo_data
                    if poster_data:
                        existing.poster_data = poster_data
                    existing.tile_about = tile_about
                    existing.prizes_json = prizes_json
                    db.session.commit()
                    msg = f"Updated. Public page: /{slug}"
                else:
                    c = Charity(
                        slug=slug,
                        name=name,
                        donation_url=url,
                        max_number=maxn,
                        draw_at=draw_at,
                        logo_data=logo_data,
                        poster_data=poster_data,
                        tile_about=tile_about,
                        prizes_json=prizes_json,
                    )
                    db.session.add(c)
                    db.session.commit()
                    msg = f"Saved. Public page: /{slug}"

    charities = Charity.query.order_by(Charity.name.asc()).all()
    remaining = {c.id: len(available_numbers(c)) for c in charities}
    connect_status = {}
    for c in charities:
        acct = (getattr(c, "stripe_account_id", None) or "").strip()
        if acct.startswith("acct_"):
            connect_status[c.id] = get_connect_status(acct)
        else:
            connect_status[c.id] = {"ok": False}

    body = """
    {% if not ok %}<header class="page-intro login-heading"><div class="shell"><h1>Admin <span class="accent">Log In</span></h1><p class="lede">Manage campaigns and site operations.</p></div></header>{% endif %}
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    {% if not ok %}
<section class="shell narrow section"><form method="post" class="panel stack">
        <label>Username <input type="text" name="username" required></label>
        <label>Password <input type="password" name="password" required></label>
        <div style="margin-top:8px"><button class="btn">Log In</button> <a href="{{ url_for('home') }}">Back to home</a></div>
      </form></section>
    {% else %}
      <div class="row workspace-logout">
        <a class="pill toolbar-logout" href="{{ url_for('admin_logout') }}">Log out</a>
      </div>
        <div class="panel stack manage-panel"><details><summary class="btn small">Create campaign</summary><form method="post" enctype="multipart/form-data" class="stack">
        <label>Slug <input type="text" name="slug" placeholder="thekehilla" required></label>
        <label>Name <input type="text" name="name" placeholder="The Kehilla" required></label>
        <label>Donation URL <input type="url" name="donation_url" placeholder="https://www.charityextra.com/charity/kehilla" required></label>
        <label>Max number <input type="number" name="max_number" value="500" min="1"></label>
        <label>Draw date &amp; time (optional)
          <input type="datetime-local" name="draw_at">
        </label>

        <label>Tile image / logo (optional)
          <input type="file" name="logo_file" accept="image/*">
        </label>

       <label>Campaign poster (optional)
         <input type="file" name="poster_file" accept="image/*">
       </label>

        <label>Short “About” (homepage tile)
          <textarea name="tile_about" rows="3" placeholder="1–2 sentences about this cause..."></textarea>
        </label>

        <label>Prizes (one per line)
          <textarea name="prizes" rows="4" placeholder="Prize 1&#10;Prize 2&#10;Prize 3"></textarea>
        </label>
        <div style="margin-top:8px"><button class="btn">Add / Save</button></div>
      </form></details><div class="manage-table"><div class="manage-row manage-columns" aria-hidden="true"><span>Campaign</span><span>Status</span><span>Stripe</span><span>Actions</span></div>{% for c in charities %}
            <article class="manage-row"><h3>{{ c.name }}</h3><div>
                {% set st = (c.campaign_status or 'live') %}
                {% if st == 'live' %}
                  <span class="badge ok">LIVE</span>
                {% elif st == 'sold_out' %}
                  <span class="badge warn">SOLD OUT</span>
                {% elif st == 'coming_soon' %}
                  <span class="badge warn">COMING SOON</span>
                {% else %}
                  <span class="badge warn">INACTIVE</span>
                {% endif %}

              </div><div><strong>Stripe</strong> · {{ "Connected" if (c.stripe_account_id or "").startswith("acct_") else "Not connected" }}</div><div class="cluster">
                <a class="pill" href="{{ url_for('charity_page', slug=c.slug) }}">Open</a>
                <a class="pill" href="{{ url_for('admin_campaign_demo', slug=c.slug) }}">Demo</a>
                <a class="pill" href="{{ url_for('edit_charity', slug=c.slug) }}">Edit</a>
                <a class="pill" href="{{ url_for('admin_charity_entries', slug=c.slug) }}">Entries</a>
                <a class="pill" href="{{ url_for('admin_charity_users', slug=c.slug) }}">Users</a>
                {# Stripe Connect status + onboarding button #}
                {% set acct = (c.stripe_account_id or '') %}
                {% if acct.startswith('acct_') %}
                  <form method="post" action="{{ url_for('admin_connect_stripe', slug=c.slug) }}"
                        style="display:inline" title="Re-open onboarding if the charity needs to update details">
                    <button class="pill" type="submit">Re-open Stripe</button>
                  </form>
                {% set cs = connect_status.get(c.id) %}
                {% if cs and cs.ok %}
                  {% if cs.charges_enabled and cs.payouts_enabled %}
                       <span class="badge ok" style="margin-left:6px">READY</span>
                  {% else %}
                       <span class="badge warn" style="margin-left:6px">NEEDS INFO</span>
                  {% endif %}
                {% endif %}
                {% else %}
                  <form method="post" action="{{ url_for('admin_connect_stripe', slug=c.slug) }}"
                        style="display:inline">
                    <button class="pill" type="submit">Connect Stripe</button>
                  </form>
                {% endif %}
                {% if c.fixed_price_enabled %}
                  <span class="badge ok" style="margin-left:6px">FIXED PRICE</span>
                {% endif %}
                <form method="post" action="{{ url_for('admin_delete_charity', slug=c.slug) }}"
                      style="display:inline" onsubmit="return confirm('Delete this campaign and all its entries/users? This cannot be undone.');">
                  <button class="btn danger small" type="submit">Delete</button>
                </form>
              </div></article>{% endfor %}</div></div>
    {% endif %}
    """
    return render(
        body,
        ok=ok,
        msg=msg,
        charities=charities,
        remaining=remaining,
        connect_status=connect_status,
        flow_progress_pct=None,
        step_current=None,
        step_total=None,
        title="Manage Charities",
    )

@app.route("/admin/charity/<slug>/demo", methods=["GET", "POST"])
def admin_campaign_demo(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))
    last_login = session.get("admin_login_time")
    if last_login:
        try:
            expired = datetime.utcnow() - datetime.fromisoformat(last_login) > app.permanent_session_lifetime
        except (ValueError, TypeError):
            expired = True
        if expired:
            return redirect(url_for("admin_charities"))

    charity = get_charity_or_404(slug)
    stage = request.args.get("stage", "details")
    limit = max(1, ticket_quantity_limit(charity, charity.max_number or 1))
    quantity = request.form.get("ticket_quantity", type=int) if request.method == "POST" else None
    quantity = max(1, min(limit, quantity or request.args.get("quantity", 1, type=int)))
    fixed = charity.fixed_price_enabled
    questions = []
    if charity.skill_enabled:
        configured = [{
            "question": charity.skill_question,
            "answers": _parse_skill_answers(charity.skill_answers_json),
            "correct": charity.skill_correct_answer,
            "count": charity.skill_display_count,
            "image": charity.skill_image_data,
        }, *safe_loads_json(charity.extra_skill_questions_json)]
        for item in configured:
            if item.get("question") and item.get("correct"):
                questions.append(dict(item, options=_choose_skill_options(
                    item["answers"], item["correct"], display_count=int(item.get("count") or 4))))

    def demo_url(next_stage):
        return url_for("admin_campaign_demo", slug=charity.slug, stage=next_stage, quantity=quantity)

    def demo_page(body, screen, **values):
        step, count = flow_step_meta(charity, stage)
        return render(body, charity=charity, demo_screen=screen, step_current=step, step_total=count, **values)

    if stage == "details":
        if request.method == "POST":
            return redirect(demo_url("skill" if questions else "checkout"), code=303)
        return render_campaign_entry(charity, charity.poster_data, "live", limit,
                                     None, False, False, demo=True)

    if stage == "skill":
        if not questions:
            return redirect(demo_url("checkout"))
        submitted = request.method == "POST"
        if submitted and all(request.form.get(f"answer_{i}") == q["correct"] for i, q in enumerate(questions)):
            return redirect(demo_url("checkout"), code=303)
        return demo_page("""
        <form class="stack question-form" method="post" action="{{ current_url }}">
          {% if incorrect %}<p class="notice error" role="alert">At least one answer is incorrect. Try again to continue.</p>{% endif %}
          {% for question in questions %}
            {% set index = loop.index0 %}
            <div class="stack question-group">
              <h3>{{ question.question }}</h3>
              {% if question.image %}<img src="{{ question.image }}" class="question-image" alt="Question image">{% endif %}
              <div class="form-grid answer-grid" style="--answer-columns:{{ 3 if question.options|length == 6 else 2 }}">
                {% for answer in question.options %}
                <label class="answer panel"><input type="radio" name="answer_{{ index }}" value="{{ answer }}" required><span>{{ answer }}</span></label>
                {% endfor %}
              </div>
            </div>
          {% endfor %}
          <div class="question-actions"><a class="btn alt question-back" href="{{ back_url }}"><span aria-hidden="true">←</span> Back</a><button class="btn" type="submit">Submit answer</button></div>
        </form>
        """, "question", questions=questions, incorrect=submitted, current_url=demo_url("skill"),
                         back_url=demo_url("details"))

    if stage not in ("checkout", "reveal", "confirmed"):
        abort(404)
    hold_pence = compute_hold_amount_pence(charity)
    unit_pence = (charity.fixed_ticket_price_pence or 0) if fixed else hold_pence
    if stage == "checkout":
        pending = {"hold_amount_pence": hold_pence, "ticket_unit_pence": unit_pence,
                   "quantity": quantity, "ticket_order_mode": ticket_order_mode(charity)}
        return render_checkout_review(charity, pending, demo_next=demo_url("confirmed" if fixed else "reveal"))
    if fixed and stage == "reveal":
        return redirect(demo_url("confirmed"))

    numbers = list(range(1, quantity + 1))
    total_pence = unit_pence * quantity if fixed else sum(numbers) * 100
    if stage == "confirmed":
        return demo_page(FIXED_CONFIRMATION, "confirm", entry=None, receipt_url=None,
                         ticket_numbers=numbers, fixed_ticket_price=fixed_ticket_price_label(charity),
                         paid_gbp=format_pounds(total_pence))

    return demo_page(TICKET_WHEEL + """
    <button id="demo-reveal" class="btn" type="button">Get My Number</button>
    <div id="demo-result" class="stack" hidden>
      <div class="ticket-numbers center" role="status"></div>
      <dl class="summary-list checkout-facts">
        <dt>Demo hold</dt><dd>{{ held }}</dd><dt>Demo donation</dt><dd>{{ donated }}</dd>
        <dt>Amount released</dt><dd>{{ released }}</dd>
      </dl>
      <a class="btn" href="{{ next_url }}">Continue to Confirmation</a>
    </div>
    <script>
    (() => {
      const button = document.getElementById("demo-reveal");
      const zone = document.getElementById("wheel-zone");
      const wheel = document.getElementById("wheel");
      const result = document.getElementById("demo-result");
      const numbers = {{ demo_numbers|tojson }};
      const duration = matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 1200;
      button.addEventListener("click", async () => {
        button.disabled = true;
        zone.style.display = "block";
        result.hidden = false;
        const summary = result.querySelector("dl");
        const link = result.querySelector("a");
        summary.hidden = link.hidden = true;
        for (const number of numbers) {
          await wheel.animate([{transform:"rotate(0turn)"},{transform:"rotate(3.25turn)"}],
                              {duration,easing:"ease-out"}).finished;
          const label = document.createElement("span");
          label.className = "ticket-number";
          label.textContent = number;
          result.querySelector(".ticket-numbers").append(label);
        }
        zone.style.display = "none";
        button.hidden = true;
        summary.hidden = link.hidden = false;
      }, {once:true});
    })();
    </script>
    """, "reveal", demo_numbers=numbers, next_url=demo_url("confirmed"),
                      held="£" + format_pounds(hold_pence * quantity),
                      donated="£" + format_pounds(total_pence),
                      released="£" + format_pounds(max(0, hold_pence * quantity - total_pence)))



@app.route("/admin/charity/<slug>/connect-stripe", methods=["POST"])
def admin_connect_stripe(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = Charity.query.filter_by(slug=slug).first_or_404()
    edit_url = url_for("edit_charity", slug=slug, _external=True)
    refresh_url = edit_url + "?stripe=refresh"
    return_url = edit_url + "?stripe=return"

    try:
        client = stripe.StripeClient(STRIPE_SECRET_KEY)
        account_id = charity.stripe_account_id
        if not account_id:
            account = client.v2.core.accounts.create({
                "display_name": charity.name,
                "dashboard": "full",
                "identity": {"country": "GB"},
                "defaults": {"responsibilities": {
                    "fees_collector": "stripe",
                    "losses_collector": "stripe",
                }},
                "configuration": {"merchant": {"capabilities": {
                    "card_payments": {"requested": True},
                }}},
                "metadata": {"getmynumber_onboarding": "v2", "charity_slug": slug},
            }, options={"idempotency_key": f"getmynumber-connect-v2-{charity.id}-{slug}"})
            account_id = account.id
            charity.stripe_account_id = account_id
            db.session.commit()
            use_v2 = True
        else:
            account = stripe.Account.retrieve(account_id)
            metadata = getattr(account, "metadata", None)
            use_v2 = getattr(metadata, "getmynumber_onboarding", None) == "v2"

        if use_v2:
            link = client.v2.core.account_links.create({
                "account": account_id,
                "use_case": {
                    "type": "account_onboarding",
                    "account_onboarding": {
                        "refresh_url": refresh_url,
                        "return_url": return_url,
                    },
                },
            })
        else:
            link = stripe.AccountLink.create(
                account=account_id, refresh_url=refresh_url,
                return_url=return_url, type="account_onboarding",
            )
    except stripe.StripeError as exc:
        app.logger.warning("Stripe Connect failed (%s, request %s)",
                           exc.code or type(exc).__name__, exc.request_id)
        flash("Stripe could not start onboarding. Check your Stripe Connect setup and try again.", "error")
        return redirect(url_for("edit_charity", slug=slug))

    return redirect(link["url"])


@app.post("/admin/charity/<slug>/status")
def admin_set_campaign_status(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = get_charity_or_404(slug)
    new_status = (request.form.get("status") or "").strip()

    if new_status not in ("live", "inactive", "sold_out", "coming_soon"):
        flash("Invalid status.")
        return redirect(url_for("edit_charity", slug=slug))

    # Hard safety: do not allow campaign to go LIVE unless Stripe Connect is set
    if new_status == "live":
        acct = (getattr(charity, "stripe_account_id", None) or "").strip()
        if not acct.startswith("acct_"):
            flash("Cannot set LIVE: this charity is not connected to Stripe for payouts yet.")
            return redirect(url_for("edit_charity", slug=slug))

    charity.campaign_status = new_status

    # Keep legacy flags in sync
    charity.is_live = (new_status == "live")
    charity.is_sold_out = (new_status == "sold_out")
    charity.is_coming_soon = (new_status == "coming_soon")

    db.session.commit()

    flash(f"Status set to: {new_status.replace('_',' ')}")
    return redirect(url_for("edit_charity", slug=slug))

@app.post("/admin/charities/<slug>/toggle-live")
def admin_toggle_charity_live(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = get_charity_or_404(slug)

    # Toggle between live and inactive using the real source of truth
    current = (getattr(charity, "campaign_status", "live") or "live").strip()
    charity.campaign_status = "inactive" if current == "live" else "live"

    # Keep legacy boolean synced (optional, but fine)
    charity.is_live = (charity.campaign_status == "live")

    db.session.commit()
    flash(f"Campaign '{charity.slug}' status is now {charity.campaign_status.upper()}.")
    return redirect(url_for("admin_charities"))

@app.post("/admin/charities/<slug>/delete")
def admin_delete_charity(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    c = Charity.query.filter_by(slug=slug).first()
    if not c:
        flash("Charity not found.")
        return redirect(url_for("admin_charities"))

    # Delete dependent rows first (no cascade defined)
    entries = Entry.query.filter_by(charity_id=c.id)
    if entries.filter(Entry.payment_intent_id.startswith("pending:") |
                      (Entry.auto_capture_intent.isnot(None) & Entry.paid.is_(False))).first():
        flash("This campaign still has payment reservations. Wait for them to finish before deleting it.")
        return redirect(url_for("admin_charities"))
    delete_entries(entries)
    TicketOrder.query.filter_by(charity_id=c.id).delete(synchronize_session=False)
    CharityUser.query.filter_by(charity_id=c.id).delete(synchronize_session=False)

    db.session.delete(c)
    db.session.commit()
    flash(f"Deleted campaign '{slug}'.")
    return redirect(url_for("admin_charities"))

@app.route("/admin/logout")
def admin_logout():
    session.clear(); flash("Logged out.")
    return redirect(url_for("admin_charities"))

@app.route("/admin/charity/<slug>", methods=["GET","POST"])
def edit_charity(slug):
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    charity = get_charity_or_404(slug)
    msg = None

    if request.method == "POST":
        charity.name = request.form.get("name", charity.name).strip()
        if "entrant_receipt_message" in request.form:
            message = request.form["entrant_receipt_message"].strip()
            if len(message) > 5000:
                msg = "The GetMyNumber receipt message must be 5,000 characters or fewer."
            else:
                charity.entrant_receipt_message = message or None
        if "winner_name" in request.form:
            winner_name = request.form["winner_name"].strip()
            if len(winner_name) > 160:
                msg = "The winner’s name must be 160 characters or fewer."
            else:
                charity.winner_name = winner_name or None
        if "charity_receipt_email" in request.form:
            charity.charity_receipt_enabled = bool(request.form.get("charity_receipt_enabled"))
            address = request.form["charity_receipt_email"].strip()
            if (address or charity.charity_receipt_enabled) and (
                len(address) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", address)
            ):
                msg = "Enter a valid email address for charity receipt copies."
            else:
                charity.charity_receipt_email = address or None
        charity.donation_url = request.form.get("donation_url", charity.donation_url).strip() or None
        # Stripe Connect account (acct_...)
        stripe_acct = (request.form.get("stripe_account_id") or "").strip()
        charity.stripe_account_id = stripe_acct or None

        # Homepage ordering (lower shows first)
        try:
            charity.home_rank = int((request.form.get("home_rank") or "").strip() or 0)
        except Exception:
            charity.home_rank = 0

        # Optional charity-page about text (used later)
        charity.page_about = (request.form.get("page_about") or "").strip() or None

        # --- Delete assets if requested ---
        if request.form.get("delete_logo"):
            charity.logo_data = None

        if request.form.get("delete_poster"):
            charity.poster_data = None

        # Optional: replace logo if a new one is uploaded
        f = request.files.get("logo_file")
        if f and f.filename:
            raw = f.read()
            if raw:
                mime = f.mimetype or "image/png"
                b64 = base64.b64encode(raw).decode("ascii")
                charity.logo_data = f"data:{mime};base64,{b64}"

        # Optional: upload campaign poster (stored as data URI)
        pf = request.files.get("poster_file")
        if pf and pf.filename:
            raw = pf.read()
            if raw:
                mime = pf.mimetype or "image/png"
                b64 = base64.b64encode(raw).decode("ascii")
                charity.poster_data = f"data:{mime};base64,{b64}"
        charity.tile_about = (request.form.get("tile_about") or "").strip()

        raw_prizes = (request.form.get("prizes") or "").strip()
        prizes_list = _parse_prizes(raw_prizes)
        charity.prizes_json = json.dumps(prizes_list) if prizes_list else None

        # New: update draw_at
        draw_raw = request.form.get("draw_at", "").strip()
        if draw_raw:
            try:
                charity.draw_at = datetime.fromisoformat(draw_raw)
            except ValueError:
                msg = "Invalid draw date/time format."
        else:
            charity.draw_at = None

                # --- numbers / toggles (set everything first, commit once) ---
        try:
            charity.max_number = int(request.form.get("max_number", charity.max_number))
        except ValueError:
            msg = "Invalid number format."

        # ===== Skill-based question config =====
        charity.skill_enabled = bool(request.form.get("skill_enabled"))

        charity.skill_question = (request.form.get("skill_question") or "").strip()

        # answers come from textarea; store as JSON array string
        raw_answers = (request.form.get("skill_answers") or "").strip()
        answers = _parse_skill_answers(raw_answers)
        charity.skill_answers_json = json.dumps(answers)

        charity.skill_correct_answer = (request.form.get("skill_correct_answer") or "").strip()

        # display count
        try:
            charity.skill_display_count = int(request.form.get("skill_display_count") or 4)
        except ValueError:
            charity.skill_display_count = 4

        # Optional: upload skill image (stored as data URI)
        sf = request.files.get("skill_image_file")
        if sf and sf.filename:
            raw = sf.read()
            if raw:
                mime = sf.mimetype or "image/png"
                b64 = base64.b64encode(raw).decode("ascii")
                charity.skill_image_data = f"data:{mime};base64,{b64}"

        # Validation: if enabled, correct answer must match one of the answers (case-insensitive)
        if charity.skill_enabled:
            if not charity.skill_question or len({answer.casefold() for answer in answers}) < 2:
                msg = "Enter a skill question and at least two different answers before enabling it."
            elif charity.skill_correct_answer.casefold() not in {answer.casefold() for answer in answers}:
                msg = "Skill question: the correct answer must match one of the answers you entered."

        if "skill_question_count" in request.form:
            count = request.form.get("skill_question_count", type=int)
            extra_questions = []
            if count is None or not 1 <= count <= 10:
                msg = "Choose between 1 and 10 questions."
                count = 1
            for i in range(2, count + 1):
                question = request.form.get(f"skill_question_{i}", "").strip()
                options = _parse_skill_answers(request.form.get(f"skill_answers_{i}", ""))
                supplied = request.form.get(f"skill_correct_{i}", "").strip()
                correct = next((option for option in options if option.casefold() == supplied.casefold()), "")
                if charity.skill_enabled and (not question or len(options) < 2 or not correct):
                    msg = f"Question {i} needs a prompt, at least two options and a matching correct answer."
                extra_questions.append(dict(question=question, answers=options, correct=correct or supplied))
            if charity.skill_enabled and count > 1:
                matched = next((a for a in answers if a.casefold() == charity.skill_correct_answer.casefold()), "")
                if not (charity.skill_question and len(answers) >= 2 and matched):
                    msg = "Question 1 needs a prompt, at least two options and a matching correct answer."
                else:
                    charity.skill_correct_answer = matched
            charity.extra_skill_questions_json = json.dumps(extra_questions) if extra_questions else None

        # Keep legacy flags in sync with campaign_status.
        # Do not read old checkbox fields here because the edit page now uses campaign_status buttons.
        charity.is_live = (charity.campaign_status == "live")
        charity.is_sold_out = (charity.campaign_status == "sold_out")
        charity.is_coming_soon = (charity.campaign_status == "coming_soon")
        charity.free_entry_enabled = bool(request.form.get("free_entry_enabled"))
        charity.postal_entry_enabled = bool(request.form.get("postal_entry_enabled"))
        charity.optional_donation_enabled = bool(request.form.get("optional_donation_enabled"))
        charity.continue_without_donating_enabled = bool(request.form.get("continue_without_donating_enabled"))
        charity.earmark_enabled = bool(request.form.get("earmark_enabled"))
        charity.show_in_past = bool(request.form.get("show_in_past"))
        charity.hide_ticket_sales = bool(request.form.get("hide_ticket_sales"))
        charity.partner_dashboard_enabled = bool(request.form.get("partner_dashboard_enabled"))
        charity.campaign_terms_enabled = bool(request.form.get("campaign_terms_enabled"))
        charity.campaign_terms_html = clean_campaign_terms(request.form.get("campaign_terms_html", ""))
        if charity.campaign_terms_enabled and not bleach.clean(charity.campaign_terms_html, tags=[], strip=True).replace("&nbsp;", "").strip():
            msg = "Enter campaign-specific terms before enabling them."

        charity.auto_live_enabled = bool(request.form.get("auto_live_enabled"))
        charity.auto_end_enabled = bool(request.form.get("auto_end_enabled"))

        for date_field, enabled, label in (
            ("auto_live_at", charity.auto_live_enabled, "Auto Live"),
            ("auto_end_at", charity.auto_end_enabled, "Auto End"),
        ):
            value = (request.form.get(date_field) or "").strip()
            try:
                date = datetime.fromisoformat(value) if value else None
                if enabled and date is None:
                    msg = f"Choose a date and time before enabling {label}."
                setattr(charity, date_field, date)
            except ValueError:
                msg = f"Enter a valid date and time for {label}."

        # Earmark options: one per line in admin textarea
        earmark_raw = (request.form.get("earmark_options") or "").strip()
        earmark_opts = []
        if earmark_raw:
            seen = set()
            for ln in earmark_raw.splitlines():
                ln = (ln or "").strip()
                if not ln:
                    continue
                k = ln.lower()
                if k in seen:
                    continue
                seen.add(k)
                earmark_opts.append(ln)

        charity.earmark_options_json = json.dumps(earmark_opts) if earmark_opts else None

        try:
            raw_hold = int(request.form.get("hold_amount_pence", charity.hold_amount_pence) or charity.hold_amount_pence)
            min_hold_pence = int(charity.max_number or 0) * 100
            charity.hold_amount_pence = max(raw_hold, min_hold_pence)
        except ValueError:
            msg = "Invalid hold amount."

        if "max_tickets_per_order" in request.form:
            enabled = bool(request.form.get("multiple_tickets_enabled"))
            quantity = request.form.get("max_tickets_per_order", type=int)
            if enabled and (quantity is None or not 2 <= quantity <= charity.max_number):
                msg = "Choose a maximum between 2 and the campaign’s total ticket count."
            else:
                charity.max_tickets_per_order = quantity if enabled else 1

        # Fixed price settings
        charity.fixed_price_enabled = bool(request.form.get("fixed_price_enabled"))
        fixed_price_raw = request.form.get("fixed_ticket_price_gbp")
        charity.fixed_ticket_price_pence = price_to_pence(fixed_price_raw, charity.fixed_ticket_price_pence or 0)
        if charity.fixed_price_enabled and charity.fixed_ticket_price_pence < 100:
            msg = "Set a fixed ticket price of at least £1 before enabling Fixed Price Mode."

        if "auto_capture_setting" in request.form:
            charity.auto_capture_enabled = bool(request.form.get("auto_capture_enabled"))
        if charity.auto_capture_enabled and (
            charity.fixed_price_enabled or charity.free_entry_enabled or charity.optional_donation_enabled
            or charity.continue_without_donating_enabled
        ):
            msg = "Automatic capture requires a number-based campaign without an optional donation or £0 checkout."

        # Commit at the end so toggles persist
        if not msg:
            db.session.commit()
            msg = "Charity updated successfully."

    # Pre-populate earmark options textarea (one per line)
    earmark_options_raw = ""
    try:
        if getattr(charity, "earmark_options_json", None):
            earmark_options_raw = "\n".join(json.loads(charity.earmark_options_json or "[]") or [])
    except Exception:
        earmark_options_raw = ""

    # Pre-populate datetime-local value
    draw_value = charity.draw_at.strftime("%Y-%m-%dT%H:%M") if charity.draw_at else ""
    min_hold_pence = int(charity.max_number or 0) * 100
    min_hold_gbp = int(min_hold_pence // 100)
    current_hold_gbp = int((int(getattr(charity, "hold_amount_pence", 0) or 0)) // 100)

    body = """
    <header class="admin-edit-header">
      <div><h1>Edit Charity</h1><p class="muted">{{ charity.name }}</p></div>
      <a class="pill" href="{{ url_for('admin_charities') }}">Back to Manage Charities</a>
    </header>
    {% if msg %}<p class="badge warn" role="alert">{{ msg }}</p>{% endif %}
    <link href="https://cdn.jsdelivr.net/npm/quill@1.3.7/dist/quill.snow.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/quill@1.3.7/dist/quill.min.js"></script>
    <form id="edit_charity_form" class="admin-edit-form" method="post" enctype="multipart/form-data" data-safe-submit>
      <div class="admin-edit-columns">
      <section class="admin-edit-panel">
      <h3>Campaign details</h3>
      <label>Name <input type="text" name="name" value="{{ charity.name }}" required></label>
      <label style="margin-top:12px">Homepage Sort Rank (lower shows first)</label>
      <input type="number" name="home_rank" value="{{ charity.home_rank or 0 }}" style="width:140px">
      <div class="muted" style="font-size:12px;margin-top:6px">
        Example: 0 shows first, 10 shows later.
      </div>
      <label>
        Donation URL <span class="muted">(optional)</span>
        <input name="donation_url" value="{{ charity.donation_url or '' }}">
      </label>
      <label>Max number <input type="number" name="max_number" value="{{ charity.max_number }}" min="1"></label>
      <label><input type="checkbox" name="hide_ticket_sales" {% if charity.hide_ticket_sales %}checked{% endif %}>
        Hide ticket sales figures from the public
      </label>
      <p class="muted">The homepage and campaign page show a quarter-filled bar. Actual figures stay visible in the entries dashboard.</p>
      <label>Draw date &amp; time (optional)
        <input type="datetime-local" name="draw_at" value="{{ draw_value }}">
      </label>
      </section>
      <section class="admin-edit-panel">
      <h3>Campaign artwork</h3>
      <label>Tile image / logo (optional)
        <input type="file" name="logo_file" accept="image/*">
      </label>

      {% if charity.logo_data %}
        <label style="display:flex;align-items:center;gap:10px;margin-top:8px">
          <input type="checkbox" name="delete_logo" value="1">
          Delete current logo
        </label>
      {% endif %}

      <label>Campaign poster (optional)
        <input type="file" name="poster_file" accept="image/*">
      </label>

      {% if charity.poster_data %}
        <label style="display:flex;align-items:center;gap:10px;margin-top:8px">
          <input type="checkbox" name="delete_poster" value="1">
          Delete current poster
        </label>
      {% endif %}

      {% if charity.poster_data %}
        <div class="muted" style="margin-top:6px;font-size:12px;">Current poster preview:</div>
        <img src="{{ charity.poster_data }}" alt="Poster preview"
             style="width:140px;height:86px;object-fit:cover;border-radius:12px;border:1px solid var(--border);display:block;margin-top:8px;">
      {% endif %}

      {% if charity.logo_data %}
        <div style="margin-top:10px">
          <div class="muted" style="font-size:12px;margin-bottom:6px">Current logo preview:</div>
          <img src="{{ charity.logo_data }}" alt="Current logo"
               style="max-width:180px;border-radius:12px;">
        </div>
      {% endif %}
      </section>
      </div>

      <section class="admin-edit-panel">
      <h3>Campaign copy and prizes</h3>
      <style>
        .about-editor-wrap{
          margin-top:6px;
        }
        .about-toolbar{
          display:flex;
          flex-wrap:wrap;
          gap:8px;
          margin:8px 0 8px 0;
        }
        .about-toolbar button{
          type:button;
          padding:8px 12px;
          border-radius:10px;
          border:1px solid var(--border);
          background:#fff;
          color:var(--text);
          font-size:13px;
          cursor:pointer;
        }
        .about-toolbar button:hover{
          background:#f3fafc;
        }
        .about-editor{
          min-height:140px;
          padding:12px 14px;
          border:1px solid var(--border);
          border-radius:12px;
          background:#fff;
          color:var(--text);
          line-height:1.5;
          outline:none;
        }
        .about-editor:focus{
          border-color:var(--brand);
          box-shadow:0 0 0 1px rgba(0,184,169,0.25);
        }
        .about-help{
          font-size:12px;
          color:var(--muted);
          margin-top:6px;
          line-height:1.4;
        }
      </style>

      <label>Short "About" (homepage tile)</label>
      <input type="hidden" name="tile_about" id="tile_about_input">

      <div class="about-editor-wrap">
        <div class="about-toolbar">
          <button type="button" onclick="formatEditor('tile_about_editor','bold')" aria-label="Bold"><strong>B</strong></button>
          <button type="button" onclick="formatEditor('tile_about_editor','italic')" aria-label="Italic"><em>I</em></button>
          <button type="button" onclick="formatEditor('tile_about_editor','underline')" aria-label="Underline"><u>U</u></button>
          <button type="button" onclick="formatEditor('tile_about_editor','insertUnorderedList')" aria-label="Bullet list">• List</button>
          <button type="button" onclick="formatEditor('tile_about_editor','insertOrderedList')" aria-label="Numbered list">1. List</button>
          <button type="button" onclick="formatEditor('tile_about_editor','formatBlock','<p>')" aria-label="Paragraph">Paragraph</button>
          <button type="button" onclick="formatEditor('tile_about_editor','formatBlock','<h3>')" aria-label="Heading">Heading</button>
          <button type="button" onclick="clearEditor('tile_about_editor')" aria-label="Clear formatting">Clear</button>
        </div>

        <div id="tile_about_editor"
             class="about-editor"
             contenteditable="true"
             role="textbox"
             aria-multiline="true"></div>

        <div class="about-help">
          Type normally, then highlight text and click <strong>B</strong>, <em>I</em> or <u>U</u>.
          Keep this one short for the homepage tile.
        </div>
      </div>

      <label style="margin-top:14px">Charity Page About (shows under poster)</label>
      <input type="hidden" name="page_about" id="page_about_input">

      <div class="about-editor-wrap">
        <div class="about-toolbar">
          <button type="button" onclick="formatEditor('page_about_editor','bold')" aria-label="Bold"><strong>B</strong></button>
          <button type="button" onclick="formatEditor('page_about_editor','italic')" aria-label="Italic"><em>I</em></button>
          <button type="button" onclick="formatEditor('page_about_editor','underline')" aria-label="Underline"><u>U</u></button>
          <button type="button" onclick="formatEditor('page_about_editor','insertUnorderedList')" aria-label="Bullet list">• List</button>
          <button type="button" onclick="formatEditor('page_about_editor','insertOrderedList')" aria-label="Numbered list">1. List</button>
          <button type="button" onclick="formatEditor('page_about_editor','formatBlock','<p>')" aria-label="Paragraph">Paragraph</button>
          <button type="button" onclick="formatEditor('page_about_editor','formatBlock','<h3>')" aria-label="Heading">Heading</button>
          <button type="button" onclick="clearEditor('page_about_editor')" aria-label="Clear formatting">Clear</button>
        </div>

        <div id="page_about_editor"
             class="about-editor"
             contenteditable="true"
             role="textbox"
             aria-multiline="true"></div>

        <div class="about-help">
          Optional. If you leave this empty, nothing will show on the charity page.
        </div>
      </div>

      <h3 style="margin-top:16px">Campaign-specific terms and conditions</h3>
      <label><input type="checkbox" name="campaign_terms_enabled" {% if charity.campaign_terms_enabled %}checked{% endif %}> Show campaign-specific terms</label>
      <input type="hidden" name="campaign_terms_html" id="campaign_terms_input">
      <div class="about-editor-wrap">
        <div class="about-toolbar">
          <button type="button" onclick="formatEditor('campaign_terms_editor','bold')">Bold</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','italic')">Italic</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','underline')">Underline</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','insertUnorderedList')">Bullets</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','insertOrderedList')">Numbered list</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','formatBlock','h3')">Heading</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','formatBlock','p')">Paragraph</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','justifyLeft')">Align left</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','justifyCenter')">Centre</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','justifyRight')">Align right</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','indent')">Indent</button>
          <button type="button" onclick="formatEditor('campaign_terms_editor','outdent')">Outdent</button>
          <select aria-label="Terms font" onchange="formatEditor('campaign_terms_editor','fontName',this.value)">
            <option value="">Font</option><option>Arial</option><option>Georgia</option><option>Verdana</option><option>Courier New</option>
          </select>
          <select aria-label="Terms text size" onchange="formatEditor('campaign_terms_editor','fontSize',this.value)">
            <option value="">Size</option><option value="2">Small</option><option value="3">Normal</option><option value="5">Large</option>
          </select>
          <button type="button" onclick="clearEditor('campaign_terms_editor')">Clear formatting</button>
        </div>
        <div class="about-editor" id="campaign_terms_editor" contenteditable="true" role="textbox"
             aria-label="Campaign-specific terms" aria-multiline="true"></div>
      </div>
      <label>Prizes (one per line)
        <textarea name="prizes" rows="5" placeholder="Prize 1&#10;Prize 2&#10;Prize 3">{{ prizes_text or "" }}</textarea>
      </label>

      </section>

      <div class="admin-edit-columns">
      <section class="admin-edit-panel">
      <h3>Payments and ticket pricing</h3>
      <input type="hidden" name="auto_capture_setting" value="1">
      <label><input type="checkbox" name="auto_capture_enabled" {% if charity.auto_capture_enabled %}checked{% endif %}> Charge automatically when the ticket number is revealed</label>
      <p class="muted">For number-based entries only. Optional donation and £0 checkout must be off. Free postal entry is separate.</p>

      <label>Hold amount (pence)
        <input
          type="number"
          name="hold_amount_pence"
          value="{{ charity.hold_amount_pence }}"
          min="{{ min_hold_pence }}"
          step="100"
        >
        <div class="muted" style="font-size:12px;margin-top:6px;line-height:1.4">
          Minimum enforced hold: <strong>£{{ min_hold_gbp }}</strong> ({{ min_hold_pence }}p) — this ensures the temporary Stripe authorisation is always at least the maximum possible ticket value.
        </div>
      </label>

      <hr style="margin:18px 0; border:none; border-top:1px solid rgba(207,227,234,0.9);">

      <h4>Fixed price tickets</h4>

      {% if charity.fixed_price_enabled %}
        <div style="margin:12px 0; padding:12px 14px; border-radius:14px; border:1px solid rgba(255,190,120,0.7);
                    background:rgba(255,190,120,0.18); color:#12313d;">
          <strong style="display:block; font-size:15px; margin-bottom:6px;">⚠ Fixed Price Mode is ON</strong>
          <div style="font-size:13px; line-height:1.45;">
            • Users are charged immediately in Stripe (no temporary hold).<br>
            • Single-ticket purchases show the ticket number on the confirmation page.<br>
            • Multi-ticket purchases reveal the ticket numbers after payment, before the confirmation page.<br>
            {% set p = (charity.fixed_ticket_price_pence or 0) %}
            • Current fixed price: <strong>£{{ p|pounds }}</strong>
            {% if p < 100 %}<br><span style="color:#b14a00;"><strong>Price is invalid</strong> — set it to at least £1 or users will be blocked.</span>{% endif %}
          </div>
        </div>
      {% endif %}

      <label style="display:flex;align-items:center;gap:10px;margin-top:10px;">
        <input type="checkbox" name="fixed_price_enabled" value="1"
               {% if charity.fixed_price_enabled %}checked{% endif %}
               style="transform:scale(1.4);">
        <strong style="font-size:16px;">Enable Fixed Price Mode (charges immediately)</strong>
      </label>

      <div class="muted" style="font-size:12px;margin-top:6px;line-height:1.4;">
        Stripe charges the fixed price per ticket immediately, with no temporary card hold.
        Single-ticket purchases show the number on the confirmation page. Multi-ticket purchases reveal
        the numbers after payment, then continue to confirmation.
      </div>

      <label style="margin-top:10px;display:block;">
        Fixed ticket price (£) <span class="muted" style="font-size:12px;">(only required if Fixed Price Mode is enabled)</span>
        <input type="number" min="0" step="0.01" name="fixed_ticket_price_gbp"
               value="{{ charity.fixed_ticket_price_pence|pounds }}">
      </label>

      <h4 style="margin-top:16px">Tickets per purchase</h4>
      <label class="row">
        <input type="checkbox" name="multiple_tickets_enabled" value="1" {% if charity.max_tickets_per_order > 1 %}checked{% endif %}>
        <span>Allow multiple tickets in one purchase</span>
      </label>
      <label>Maximum tickets per purchase
        <input type="number" name="max_tickets_per_order" min="2" value="{{ [2, charity.max_tickets_per_order]|max }}">
        <span class="muted">Checkout also limits the quantity to remaining stock and the card payment limit.</span>
      </label>

      <h4 style="margin-top:16px">Winner and receipt copies</h4>
      <label>Winner’s public display name <span class="muted">(optional)</span>
        <input name="winner_name" maxlength="160" value="{{ charity.winner_name or '' }}">
        <span class="muted">Shown on the homepage card and campaign page. Clear the name to remove it.</span>
      </label>
      <label class="row">
        <input type="checkbox" name="charity_receipt_enabled" value="1" {% if charity.charity_receipt_enabled %}checked{% endif %}>
        <span>Email the charity a copy of each payment confirmation</span>
      </label>
      <label>Charity receipt email
        <input type="email" name="charity_receipt_email" maxlength="254" value="{{ charity.charity_receipt_email or '' }}">
        <span class="muted">Copies include the entrant’s name, email and phone number, plus the payment amount and ticket numbers.</span>
      </label>

      <h4 style="margin-top:16px">GetMyNumber receipt</h4>
      <label>Message to entrants
        <textarea name="entrant_receipt_message" rows="6" maxlength="5000">{{ charity.entrant_receipt_message or '' }}</textarea>
        <span class="muted">Write your own message or leave it blank to use the default thank-you. The receipt also includes the campaign name, its uploaded logo, and the payment and ticket details.</span>
      </label>

      <h4 style="margin-top:16px">Stripe Connect</h4>

      <label style="margin-top:10px;display:block">
        Charity’s Stripe Connected Account ID
        <input
          type="text"
          name="stripe_account_id"
          value="{{ charity.stripe_account_id or '' }}"
          placeholder="acct_1234..."
        >
        <div class="muted" style="font-size:12px;margin-top:6px;line-height:1.4">
          This should be the charity’s Stripe Connect account ID (starts with <code>acct_</code>).
          Your code will use this to route captured donations to the correct charity.
        </div>
      </label>

      {% if charity.stripe_account_id %}
        <p class="muted" style="margin-top:8px">
          Currently set to: <strong>{{ charity.stripe_account_id }}</strong>
        </p>
      {% endif %}

      </section>
      <section class="admin-edit-panel">
      <h3>Entry and partner options</h3>
      <label style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <input type="checkbox" name="show_in_past" {% if charity.show_in_past %}checked{% endif %}>
        Mark as a past campaign on the homepage
      </label>
      <label><input type="checkbox" name="partner_dashboard_enabled" {% if charity.partner_dashboard_enabled %}checked{% endif %}> Enable the live dashboard for this campaign’s partners</label>

      <label style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <input type="checkbox" name="free_entry_enabled" {% if charity.free_entry_enabled %}checked{% endif %}>
        Free entry available (allow £0 path)
      </label>

      <label style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <input type="checkbox" name="postal_entry_enabled" {% if charity.postal_entry_enabled %}checked{% endif %}>
        Free postal entry available
      </label>

      <label style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <input type="checkbox" name="optional_donation_enabled" {% if charity.optional_donation_enabled %}checked{% endif %}>
        Optional donation amount (allow £0 / editable donation)
      </label>

      <label style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <input type="checkbox" name="continue_without_donating_enabled"
               {% if charity.continue_without_donating_enabled %}checked{% endif %}>
        Show “Continue without donating” button (ends flow with £0 and releases hold)
      </label>

      <label style="display:flex;align-items:center;gap:10px;margin-top:12px;">
        <input type="checkbox" name="earmark_enabled" {% if charity.earmark_enabled %}checked{% endif %}>
        <div>
          <div style="font-weight:800;">Enable donation direction options</div>
          <div class="muted" style="font-size:12px;">
            Allows supporters to optionally direct their donation to a specific arm of {{ charity.name }}.
          </div>
        </div>
      </label>

      <div style="margin-top:10px;">
        <label style="display:block;font-weight:800;margin-bottom:6px;">
          Donation options (one per line)
        </label>
        <textarea name="earmark_options" rows="5" style="width:100%;border-radius:14px;padding:10px;">{{ earmark_options_raw }}</textarea>
        <div class="muted" style="font-size:12px;margin-top:6px;">
          Example: “Youth programme”, “Food bank”, “Education fund”.
        </div>
      </div>


      </section>
      </div>

      <section class="admin-edit-panel">
      <h3>Skill-based questions</h3>

      <label style="display:flex;gap:8px;align-items:center;margin-top:8px">
        <input type="checkbox" name="skill_enabled" {% if charity.skill_enabled %}checked{% endif %}>
        Enable skill question before entry proceeds
      </label>

      <label style="margin-top:10px;display:block">
        Question text
        <textarea name="skill_question" rows="3" placeholder="Type your question here...">{% if charity.skill_question %}{{ charity.skill_question }}{% endif %}</textarea>
      </label>

      <label style="margin-top:10px;display:block">
        Upload question image (optional)
        <input type="file" name="skill_image_file" accept="image/*">
      </label>

      {% if charity.skill_image_data %}
        <div style="margin-top:10px">
          <div class="muted" style="font-size:12px;margin-bottom:6px">Current question image preview:</div>
          <img src="{{ charity.skill_image_data }}" alt="Skill question image"
               style="max-width:260px;border-radius:12px;border:1px solid rgba(207,227,234,0.9);">
        </div>
      {% endif %}

      <label style="margin-top:10px;display:block">
        Answer bank (one per line)
        <textarea name="skill_answers" rows="6" placeholder="Answer 1&#10;Answer 2&#10;Answer 3&#10;...">{% if skill_answers_text %}{{ skill_answers_text }}{% endif %}</textarea>
        <div class="muted" style="font-size:12px;margin-top:6px;line-height:1.4">
          You can enter many answers here. The frontend will show a rotating subset each time.
        </div>
      </label>

      <label style="margin-top:10px;display:block">
        Correct answer (must match one line above)
        <input type="text" name="skill_correct_answer" value="{{ charity.skill_correct_answer or '' }}" placeholder="Paste the exact correct answer here">
      </label>

      <label style="margin-top:10px;display:block">
        Number of options to show on the frontend
        <input type="number" name="skill_display_count" min="2" max="8" value="{{ charity.skill_display_count or 4 }}">
      </label>

      <label>Number of multiple-choice questions
        <select id="skill-question-count" name="skill_question_count">
          {% for i in range(1, 11) %}<option value="{{ i }}" {% if i == extra_questions|length + 1 %}selected{% endif %}>{{ i }}</option>{% endfor %}
        </select>
      </label>
      {% for i in range(2, 11) %}
        {% set q = extra_questions[i - 2] if i - 2 < extra_questions|length else {} %}
        <fieldset class="card secondary extra-skill-question" data-number="{{ i }}">
          <legend>Question {{ i }}</legend>
          <label>Prompt<input name="skill_question_{{ i }}" value="{{ q.get('question', '') }}"></label>
          <label>Answer choices (one per line)<textarea name="skill_answers_{{ i }}" rows="4">{{ q.get('answers', [])|join('\n') }}</textarea></label>
          <label>Correct answer<input name="skill_correct_{{ i }}" value="{{ q.get('correct', '') }}"></label>
        </fieldset>
      {% endfor %}
      <script>
        (() => {
          const count = document.getElementById('skill-question-count');
          const questions = document.querySelectorAll('.extra-skill-question');
          function update() {
            questions.forEach(question => {
              question.hidden = Number(question.dataset.number) > Number(count.value);
              question.disabled = question.hidden;
            });
          }
          count.addEventListener('change', update);
          update();
        })();
      </script>

      </section>
      <div class="admin-edit-columns">
      <section class="admin-edit-panel">
      <h3>Campaign status</h3>

      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        <button class="btn" type="submit"
                formmethod="post"
                formaction="{{ url_for('admin_set_campaign_status', slug=charity.slug) }}"
                name="status" value="live">Set Live</button>

        <button class="btn" type="submit"
                formmethod="post"
                formaction="{{ url_for('admin_set_campaign_status', slug=charity.slug) }}"
                name="status" value="inactive">Set Inactive</button>

        <button class="btn" type="submit"
                formmethod="post"
                formaction="{{ url_for('admin_set_campaign_status', slug=charity.slug) }}"
                name="status" value="coming_soon">Set Coming Soon</button>
 
        <button class="btn" type="submit"
                formmethod="post"
                formaction="{{ url_for('admin_set_campaign_status', slug=charity.slug) }}"
                name="status" value="sold_out">Set Sold Out</button>
      </div>

      <p class="muted" style="margin-top:8px;">
        Current: <strong>{{ (charity.campaign_status or 'live').replace('_', ' ')|title }}</strong>
      </p>

      </section>
      <section class="admin-edit-panel">
      <h3>Automatic status scheduling</h3>

      <label style="display:flex;gap:8px;align-items:center;margin-top:8px">
        <input type="checkbox" name="auto_live_enabled" {% if charity.auto_live_enabled %}checked{% endif %}>
        Automatically switch this campaign to LIVE at a specific date/time
      </label>

      <label style="margin-top:10px;display:block">
        Auto LIVE date/time (24h)
        <input type="datetime-local" name="auto_live_at"
               value="{{ charity.auto_live_at.strftime('%Y-%m-%dT%H:%M') if charity.auto_live_at else '' }}">
      </label>

      <label style="display:flex;gap:8px;align-items:center;margin-top:14px">
        <input type="checkbox" name="auto_end_enabled" {% if charity.auto_end_enabled %}checked{% endif %}>
        Automatically END this campaign at a specific date/time (stops entries)
      </label>

      <label style="margin-top:10px;display:block">
        Auto END date/time (24h)
        <input type="datetime-local" name="auto_end_at"
               value="{{ charity.auto_end_at.strftime('%Y-%m-%dT%H:%M') if charity.auto_end_at else '' }}">
      </label>

      <div class="muted" style="font-size:12px;margin-top:8px;line-height:1.4">
        When Auto END triggers, the campaign will switch to <strong>inactive</strong> (no new entries).
      </div>

      </section>
      </div>
      <div class="admin-edit-actions"><button class="btn" type="submit">Save Changes</button></div>
    </form>
        <script>
      const editorSelections = new Map();
      document.addEventListener('selectionchange', () => {
        const selection = window.getSelection();
        if (!selection?.rangeCount) return;
        const range = selection.getRangeAt(0);
        const container = range.commonAncestorContainer;
        const editor = (container.nodeType === Node.ELEMENT_NODE ? container : container.parentElement)?.closest('.about-editor');
        if (editor) editorSelections.set(editor.id, range.cloneRange());
      });
      document.querySelectorAll('.about-toolbar button').forEach(button => {
        button.addEventListener('mousedown', event => event.preventDefault());
      });

      function focusEditor(editorId) {
        const editor = document.getElementById(editorId);
        if (!editor) return;
        editor.focus();
        const range = editorSelections.get(editorId);
        if (range && editor.contains(range.commonAncestorContainer)) {
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
        }
      }

      function formatEditor(editorId, command, value = null) {
        focusEditor(editorId);
        document.execCommand(command, false, value);
      }

      function clearEditor(editorId) {
        const editor = document.getElementById(editorId);
        if (!editor) return;
        focusEditor(editorId);
        document.execCommand('removeFormat', false, null);
        document.execCommand('unlink', false, null);
      }

      const tileAboutData = {{ (charity.tile_about or "")|tojson }};
      const pageAboutData = {{ (charity.page_about or "")|tojson }};

      document.getElementById('tile_about_editor').innerHTML = tileAboutData || "";
      document.getElementById('page_about_editor').innerHTML = pageAboutData || "";
      document.getElementById('campaign_terms_editor').innerHTML = {{ clean_terms|tojson }};

      document.getElementById('edit_charity_form').addEventListener('submit', function () {
        document.getElementById('campaign_terms_input').value =
          document.getElementById('campaign_terms_editor').innerHTML.trim();
        document.getElementById('tile_about_input').value =
          document.getElementById('tile_about_editor').innerHTML.trim();

        document.getElementById('page_about_input').value =
          document.getElementById('page_about_editor').innerHTML.trim();
      });
    </script>
    """
    skill_answers_text = ""
    try:
        skill_answers_text = "\n".join(_parse_skill_answers(getattr(charity, "skill_answers_json", "") or ""))
    except Exception:
        skill_answers_text = ""

    prizes_text = ""
    try:
        prizes_text = "\n".join(_parse_prizes(getattr(charity, "prizes_json", "") or ""))
    except Exception:
        prizes_text = ""

    return render(
        body, 
        charity=charity,
        msg=msg, 
        earmark_options_raw=earmark_options_raw,
        draw_value=draw_value,
        skill_answers_text=skill_answers_text,
        clean_terms=clean_campaign_terms(charity.campaign_terms_html or ""), 
        min_hold=min_hold_gbp,
        current_hold_gbp=current_hold_gbp,
        prizes_text=prizes_text,
        extra_questions=safe_loads_json(charity.extra_skill_questions_json) or [],
        title=f"Edit {charity.name}",
    )

ENTRY_OVERVIEW = """
    <details style="margin:10px 0">
      <summary class="pill">Taken and available numbers</summary>
      {% if area == 'admin' %}
        <div style="margin:8px 0">
          <a class="pill" href="{{ url_for('inventory_csv', area='admin', slug=charity.slug) }}">Download taken/ available numbers</a>
        </div>
      {% endif %}
      <h3>Taken or reserved</h3>
      <div class="inventory-grid">{% for n in inventory.taken %}<span class="ticket-chip ticket-taken">{{ n }}</span>{% else %}None{% endfor %}</div>
      <h3 style="margin-top:10px">Available</h3>
      <div class="inventory-grid">{% for n in inventory.available %}<span class="ticket-chip">{{ n }}</span>{% else %}None{% endfor %}</div>
    </details>
"""


def ticket_inventory(charity, *, show_only_revealed=False):
    query = db.session.query(Entry.number, Entry.paid).filter(Entry.charity_id == charity.id)
    if show_only_revealed:
        query = query.filter(
            Entry.number_display_pending.is_(False),
            db.or_(Entry.ticket_order_token.is_not(None), Entry.payment_intent_id.is_(None),
                   ~Entry.payment_intent_id.startswith("pending:")),
        )
    rows = query.all()
    taken = {row.number for row in rows if 1 <= row.number <= charity.max_number}
    return dict(taken=sorted(taken), sold=sum(bool(row.paid) for row in rows), total=charity.max_number,
                available=[n for n in range(1, charity.max_number + 1) if n not in taken])


def entries_campaign(area, slug, dashboard=False):
    if area == "admin" and session.get("admin_ok"):
        return Charity.query.filter_by(slug=slug).first_or_404()
    if area == "partner":
        charity = partner_guard(slug)
        if charity and (not dashboard or charity.partner_dashboard_enabled):
            return charity
    abort(403)


@app.get("/<area>/campaign/<slug>/numbers")
def campaign_inventory(area, slug):
    if area == "admin":
        if not session.get("admin_ok"):
            return redirect(url_for("admin_charities"))
        charity = Charity.query.filter_by(slug=slug).first_or_404()
    elif area == "partner":
        charity = partner_guard(slug)
        if not charity:
            return redirect(url_for("partner_login"))
    else:
        abort(404)
    return render("""
    <div class="panel stack number-inventory">
    <div class="cluster inventory-toolbar"><a class="btn small alt" href="{{ url_for('admin_charity_entries' if area == 'admin' else 'partner_entries', slug=charity.slug) }}">Back to Entries</a>{% if area == "admin" %}<a class="btn small alt" href="{{ url_for('inventory_csv', area=area, slug=charity.slug) }}">Download numbers</a>{% endif %}</div>
    <div class="inventory-sections">
      <section class="number-group number-group-taken"><h2>Taken or reserved <span class="number-count">{{ inventory.taken|length }}</span></h2><div class="inventory-grid" aria-label="Taken or reserved ticket numbers">{% for n in inventory.taken %}<span class="ticket-chip ticket-taken">{{ n }}</span>{% else %}<p class="muted">None</p>{% endfor %}</div></section>
      <section class="number-group number-group-available"><h2>Available <span class="number-count">{{ inventory.available|length }}</span></h2><div class="inventory-grid" aria-label="Available ticket numbers">{% for n in inventory.available %}<span class="ticket-chip">{{ n }}</span>{% else %}<p class="muted">None</p>{% endfor %}</div></section>
    </div></div>
    """, title="Taken and available numbers", charity=charity, area=area, inventory=ticket_inventory(charity))


@app.get("/<area>/campaign/<slug>/numbers.csv")
def inventory_csv(area, slug):
    inventory = ticket_inventory(entries_campaign(area, slug))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Numbers taken", "Numbers available"])
    writer.writerows(zip_longest(inventory["taken"], inventory["available"], fillvalue=""))
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv",
                     as_attachment=True, download_name=f"{slug}_numbers.csv", max_age=0)


@app.get("/<area>/campaign/<slug>/live/status")
def dashboard_status(area, slug):
    charity = entries_campaign(area, slug, dashboard=True)
    deadline = campaign_draw_deadline(charity)
    inventory = ticket_inventory(charity, show_only_revealed=True)
    return jsonify(taken=inventory["taken"], available=inventory["available"],
                   sold=inventory["sold"], total=inventory["total"], left=len(inventory["available"]),
                   draw=deadline.isoformat() if deadline else None
    ), 200, {"Cache-Control": "no-store"}


@app.get("/<area>/campaign/<slug>/live")
def live_dashboard(area, slug):
    charity = entries_campaign(area, slug, dashboard=True)
    return render("""
    <style>
      body.live-dashboard-page{min-height:100dvh;display:block;overflow-x:clip;overflow-y:auto}
      .live-dashboard-page > .wrap{width:100%;max-width:none;min-width:0;padding:clamp(10px,2vw,24px);margin:0}
      .live-dashboard-page > .wrap > .footer{display:none}
      #main.live-dashboard-card{height:auto;max-width:1400px;margin-inline:auto;padding:0;border:0;box-shadow:none}
      .live-board{display:grid;align-content:start;gap:14px;padding:clamp(9px,2vw,20px);min-width:0}
      .live-board:fullscreen{width:100%;height:100%;overflow:auto}
      .live-board header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
      .live-board-brand{display:flex;align-items:center;gap:12px;min-width:0}
      .live-board-brand img{width:clamp(36px,5vw,54px);height:clamp(36px,5vw,54px);object-fit:contain}
      .live-board-title h1{font-size:clamp(1.4rem,3.5vw,2.5rem);line-height:1.08;overflow-wrap:anywhere}
      #draw-countdown{margin-top:4px;font-size:clamp(.84rem,1.8vw,1.1rem);font-variant-numeric:tabular-nums;color:var(--muted)}
      .live-board-actions{display:flex;flex-wrap:wrap;gap:7px}
      .live-board main{display:grid;grid-template-columns:minmax(0,3fr) minmax(155px,1fr);gap:12px}
      .live-board main>section,.live-board aside,.live-board footer{min-width:0}
      .live-board .inventory-grid{grid-template-columns:repeat(auto-fill,minmax(min(100%,38px),1fr));gap:4px;align-content:start}
      .live-board aside{display:grid;align-content:start;gap:10px}
      .live-board-number-list{margin:0;max-height:16rem;overflow:auto;font-size:.9rem;line-height:1.45;overflow-wrap:anywhere}
      .live-board footer{padding:10px 12px;border:1px solid #bfd1d1;border-radius:6px;background:#f5fbf8;font-size:.9rem}
      #live-update:empty,#fullscreen-status:empty{display:none}
      @media(max-width:600px){
        .live-board main{grid-template-columns:minmax(0,1fr)}
        .live-board aside{grid-template-columns:repeat(2,minmax(0,1fr))}
        .live-board-number-list{max-height:10rem}
      }
    </style>
    <section class="live-board" id="live-board">
      <header>
        <div class="live-board-brand">
          {% if logo %}<img src="{{ campaign_artwork_url(charity.slug, logo, 'campaign_receipt_logo') }}" alt="{{ charity.name }} logo" decoding="async">{% endif %}
          <div class="live-board-title"><h1>{{ charity.name }}</h1><p id="draw-countdown"></p></div>
        </div>
        <div class="live-board-actions">
          <a class="btn small alt" href="{{ url_for('admin_charity_entries' if area == 'admin' else 'partner_entries', slug=charity.slug) }}">Back to Entries</a>
          <button class="btn small alt" type="button" id="full-screen">Full screen</button>
        </div>
      </header>
      <main>
        <section class="number-group"><h2>Ticket numbers</h2><div class="inventory-grid" id="live-grid" aria-label="Ticket numbers"></div></section>
        <aside aria-label="Ticket status">
          <section class="number-group number-group-taken"><h2>Taken</h2><p class="live-board-number-list" id="live-taken"></p></section>
          <section class="number-group number-group-available"><h2>Available</h2><p class="live-board-number-list" id="live-available"></p></section>
        </aside>
      </main>
      <footer>
        <p id="live-update" class="muted" role="status"></p>
        <p id="fullscreen-status" class="muted" role="status"></p>
        <div class="row" style="justify-content:space-between">
          <strong id="live-sold"></strong><strong id="live-left"></strong>
        </div>
        <div class="progress" style="margin-top:6px"><i id="live-progress"></i></div>
      </footer>
    </section>
    <script>
    (() => {
      const byId = id => document.getElementById(id);
      const board = byId('live-board');
      const button = byId('full-screen');
      const endpoint = {{ url_for('dashboard_status', area=area, slug=charity.slug)|tojson }};
      let draw = null;
      let fingerprint = '';
      const ticketGrid = byId('live-grid');

      const fullscreenStatus = byId('fullscreen-status');
      button.addEventListener('click', async () => {
        try {
          if (!document.fullscreenEnabled || !board.requestFullscreen) {
            throw new Error('Fullscreen is unavailable');
          }
          if (document.fullscreenElement) await document.exitFullscreen();
          else await board.requestFullscreen();
          fullscreenStatus.textContent = '';
        } catch {
          fullscreenStatus.textContent = 'Full screen is unavailable in this browser. Open the dashboard in a regular browser tab to try again.';
        }
      });
      document.addEventListener('fullscreenchange', () => {
        button.textContent = document.fullscreenElement ? 'Exit full screen' : 'Full screen';
      });
      function countdown() {
        if (!draw) { byId('draw-countdown').textContent = 'Draw time to be announced'; return; }
        const seconds = Math.ceil((new Date(draw) - new Date()) / 1000);
        if (seconds <= 0) { byId('draw-countdown').textContent = 'Draw time has passed'; return; }
        byId('draw-countdown').textContent = 'Draw in ' + Math.floor(seconds / 86400) + 'd ' +
          Math.floor(seconds / 3600) % 24 + 'h ' + Math.floor(seconds / 60) % 60 + 'm ' + seconds % 60 + 's';
      }
      async function update() {
        try {
          const response = await fetch(endpoint, {cache:'no-store'});
          if (response.status === 403) {
            ['live-grid','live-taken','live-available','live-sold','live-left'].forEach(id => byId(id).textContent = '');
            byId('live-progress').style.width = '0%';
            byId('live-update').textContent = 'Dashboard access has ended.';
            return;
          }
          if (!response.ok) throw new Error('refresh failed');
          const data = await response.json();
          draw = data.draw;
          countdown();
          const next = JSON.stringify([data.total, data.taken]);
          if (next !== fingerprint) {
            const taken = new Set(data.taken);
            const grid = document.createDocumentFragment();
            for (let n = 1; n <= data.total; n++) {
              const chip = document.createElement('span');
              chip.className = taken.has(n) ? 'ticket-chip ticket-taken' : 'ticket-chip';
              chip.textContent = n;
              chip.setAttribute('aria-label', n + (taken.has(n) ? ' taken' : ' available'));
              grid.appendChild(chip);
            }
            ticketGrid.replaceChildren(grid);
            byId('live-taken').textContent = data.taken.join(', ') || 'None';
            byId('live-available').textContent = data.available.join(', ') || 'None';
            fingerprint = next;
          }
          const pct = data.total ? Math.floor(100 * data.sold / data.total) : 0;
          byId('live-sold').textContent = 'Tickets sold: ' + data.sold + ' / ' + data.total + ' (' + pct + '%)';
          byId('live-left').textContent = 'Tickets left: ' + data.left;
          byId('live-progress').style.width = Math.min(100, pct) + '%';
          byId('live-update').textContent = '';
        } catch { byId('live-update').textContent = 'Could not refresh. Retrying…'; }
        setTimeout(update, 5000);
      }
      setInterval(countdown, 1000);
      update();
    })();
    </script>
    """, charity=charity, area=area, logo=charity.logo_data or
        (KEHILLA_LOGO_DATA_URI if slug == "thekehilla" else None),
        layout_mode="layout-wide live-dashboard-page", page_class="live-dashboard-card",
        title=f"{charity.name} – Live dashboard"), 200, {"Cache-Control": "no-store"}


# ====== ADMIN: ENTRIES / CSV / BULK ==========================================

def campaign_earmark_values(charity):
    recorded = db.session.query(Entry.earmark_arm).filter(
        Entry.charity_id == charity.id,
        Entry.earmark_arm.isnot(None),
        Entry.earmark_arm != "",
    ).distinct().all()
    configured = safe_loads_json(charity.earmark_options_json) if charity.earmark_enabled else []
    options = configured if isinstance(configured, list) else []
    return sorted({value.strip() for value in [*options, *(value for (value,) in recorded)]
                   if isinstance(value, str) and value.strip()}, key=str.casefold)


@app.route("/admin/charity/<slug>/entries")
def admin_charity_entries(slug):
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    charity = Charity.query.filter_by(slug=slug).first_or_404()
    flt = request.args.get("filter")
    earmark_values = campaign_earmark_values(charity)
    earmark = (request.args.get("earmark") or "").strip() if earmark_values else ""

    q = Entry.query.filter_by(charity_id=charity.id)

    if flt == "paid":
        q = q.filter(Entry.entries_paid.is_(True))
    elif flt == "unpaid":
        q = q.filter(Entry.entries_paid.is_(False))

    # Earmark filter
    # - earmark="__none__" means entries with no earmark
    # - otherwise filter exact match
    if earmark == "__none__":
        q = q.filter((Entry.earmark_arm.is_(None)) | (Entry.earmark_arm == ""))
    elif earmark:
        q = q.filter(Entry.earmark_arm == earmark)

    entries = q.order_by(Entry.id.desc()).all()


    body = """
    
    <p class="muted">Total: {{ entries|length }}</p>

    <div class="entry-summary">
      <div>Tickets sold<strong>{{ inventory.sold }}</strong></div>
      <div>Tickets left<strong>{{ inventory.available|length }}</strong></div>
    </div>
<div class="panel stack entries-table-panel"><div class="entries-topline"><details class="entry-search">
  <summary class="btn small alt">Search Entries</summary>
  <div class="entry-search-fields">
    <label>Name<input type="search" data-entry-search="name" autocomplete="off"></label>
    <label>Email<input type="search" data-entry-search="email" autocomplete="off"></label>
    <label>Phone<input type="search" data-entry-search="phone" autocomplete="off" inputmode="tel"></label>
    <label>Ticket number<input type="search" data-entry-search="number" autocomplete="off" inputmode="numeric"></label>
  </div>
  <p class="muted entry-search-result" role="status" hidden></p>
</details><div class="cluster entries-top-actions"><details class="entry-import-disclosure">
      <summary class="btn small alt">Import CSV</summary>
    <form method="post" class="entry-import"
          action="{{ url_for('admin_charity_entries_import_csv', slug=charity.slug) }}"
          enctype="multipart/form-data"
          style="margin:10px 0; padding:10px; border:1px solid var(--border); border-radius:12px;">
      <div class="row" style="gap:10px; align-items:flex-end;">
        <label style="max-width:380px;">
          Restore entries from CSV
          <input type="file" name="csv_file" accept=".csv" required>
        </label>
        <button class="pill" type="submit"
                onclick="return confirm('Import this CSV into this campaign? Existing numbers will be updated, missing ones will be created.');">
          Upload & Import
        </button>
      </div>
      <p class="muted" style="margin:6px 0 0 0;">
        Tip: upload a CSV previously downloaded from this campaign.
      </p>
    </form>
    </details><a class="btn small alt"
         href="{{ url_for('admin_charity_entries_csv',
                          slug=charity.slug,
                          filter=request.args.get('filter',''),
                          earmark=earmark) }}">
        Download Entries
      </a><a class="btn small alt" href="{{ url_for('campaign_inventory', area=area, slug=charity.slug) }}">View numbers</a>
{% if area == 'admin' or charity.partner_dashboard_enabled %}
        <a class="btn small live-dashboard-link" href="{{ url_for('live_dashboard', area=area, slug=charity.slug) }}" target="_blank" rel="noopener">Live dashboard</a>
      {% endif %}</div></div><div class="cluster entry-toolbar entry-actions"><div class="cluster"><a class="btn small alt" href="{{ url_for('admin_charity_entries', slug=charity.slug, earmark=earmark) }}">All</a><a class="btn small alt" href="{{ url_for('admin_charity_entries', slug=charity.slug, filter='paid', earmark=earmark) }}">Paid</a><a class="btn small alt" href="{{ url_for('admin_charity_entries', slug=charity.slug, filter='unpaid', earmark=earmark) }}">Unpaid</a>{% if not charity.show_in_past %}<a class="btn small alt" href="{{ url_for('admin_new_entry', slug=charity.slug) }}">Add Entry</a>{% endif %}</div></div>

    

    {% if earmark_values %}
    <form method="get" class="entry-filter" action="{{ url_for('admin_charity_entries', slug=charity.slug) }}">
      <input type="hidden" name="filter" value="{{ request.args.get('filter','') }}">
      <label style="max-width:260px;">
        Earmark filter
        <select name="earmark">
          <option value="" {% if not earmark %}selected{% endif %}>All earmarks</option>
          <option value="__none__" {% if earmark=='__none__' %}selected{% endif %}>No earmark</option>
          {% for opt in earmark_values %}
            <option value="{{ opt }}" {% if earmark==opt %}selected{% endif %}>{{ opt }}</option>
          {% endfor %}
        </select>
      </label>
      <button class="pill" type="submit">Apply</button>
      {% if earmark %}
        <a class="pill" href="{{ url_for('admin_charity_entries', slug=charity.slug, filter=request.args.get('filter','')) }}">Clear</a>
      {% endif %}
    </form>
    {% endif %}


    <form method="post" action="{{ url_for('admin_bulk_entries', slug=charity.slug, next=request.full_path) }}">
      <div class="cluster entry-bulk-actions">
        <button class="btn small alt" type="submit" name="action" value="mark_paid">Mark selected paid</button>
        <button class="btn small alt" type="submit" name="action" value="mark_unpaid">Unmark</button>
        <button class="btn danger small" type="submit" name="action" value="delete"
                onclick="return confirm('Delete selected entries?')">Delete</button>
      </div>

      <p id="entry-table-hint" class="muted entry-table-hint">Swipe across the table to see all columns and actions.</p>
      <div class="entry-table-scroll" tabindex="0" role="region" aria-label="Campaign entries" aria-describedby="entry-table-hint">
      <table class="records-table entry-records-table" role="table">
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" role="columnheader" class="record-selection"><label><input type="checkbox" aria-label="Select all entries" ></label></th>
            <th scope="col" role="columnheader">ID</th><th scope="col" role="columnheader">Name</th><th scope="col" role="columnheader">Email</th><th scope="col" role="columnheader">Phone</th>{% if earmark_values %}<th scope="col" role="columnheader">Earmark</th>{% endif %}
	    <th scope="col" role="columnheader">Number</th><th scope="col" role="columnheader">Created</th><th scope="col" role="columnheader">Paid</th><th scope="col" role="columnheader">Actions</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          {% for e in entries %}
            <tr role="row">
              <td class="record-selection" role="cell"><input class="rowcb" type="checkbox" aria-label="Select ticket {{ e.number }}" name="ids" value="{{ e.id }}"></td>
              <td role="cell" data-label="ID">{{ e.payment_ref }}</td>
              <td role="cell" data-label="Name">{{ e.name }}</td>
              <td role="cell" data-label="Email">{{ e.email }}</td>
              <td role="cell" data-label="Phone">{{ e.phone }}</td>
              {% if earmark_values %}<td class="muted" role="cell" data-label="Earmark">{{ e.earmark_arm or "" }}</td>{% endif %}
              <td role="cell" data-label="Number"><strong>#{{ e.number }}</strong></td>           
              <td role="cell" data-label="Created">{{ e.created_at.strftime("%Y-%m-%d %H:%M") if e.created_at else "" }}</td>
              <td role="cell" data-label="Paid">
                {{ "Yes" if e.entries_paid else "No" }}
                {% if e.entries_paid_at %}<span class="muted">({{ e.entries_paid_at.strftime("%Y-%m-%d %H:%M") }})</span>{% endif %}
              </td>
              <td class="record-actions" role="cell">
                  <button
                    class="pill"
                    type="submit"
                    formmethod="post"
                    name="paid" value="{{ '0' if e.entries_paid else '1' }}"
                    formaction="{{ url_for('toggle_paid', entry_id=e.id, next=request.full_path) }}"
                  >
                    {{ "Unmark" if e.entries_paid else "Mark paid" }}
                  </button>

                <a class="pill" href="{{ url_for('admin_edit_entry', slug=charity.slug, entry_id=e.id) }}">Edit</a>
                """ + ENTRY_RECEIPT_ACTION + """

                <button class="btn danger small" type="submit"
                        formaction="{{ url_for('admin_delete_entry', slug=charity.slug, entry_id=e.id) }}"
                        onclick="return confirm('Delete this entry?')">Delete</button>
              </td>
            </tr>
          {% endfor %}
        </tbody>
      </table>
      </div>
    </form><script>
(() => {
  const panel = document.querySelector(".entries-table-panel");
  const search = panel.querySelector(".entry-search");
  const controls = [...search.querySelectorAll("[data-entry-search]")];
  const rows = [...panel.querySelectorAll(".entry-records-table tbody tr")];
  const master = panel.querySelector(".entry-records-table thead input[type=checkbox]");
  const result = search.querySelector(".entry-search-result");
  const text = value => value.trim().toLowerCase();
  const digits = value => value.replace(/[^0-9]/g, "");
  const phone = value => digits(value).replace(/^(?:0044|44)(?=[0-9]{10}$)/, "0");
  const cells = {name:"Name", email:"Email", phone:"Phone", number:"Number"};
  function update() {
    const terms = controls.map(input => [input.dataset.entrySearch, text(input.value)]).filter(([,value]) => value);
    let shown = 0;
    for (const row of rows) {
      const matches = terms.every(([key,value]) => {
        const cell = row.querySelector('[data-label="' + cells[key] + '"]');
        if (!cell) return false;
        const content = cell.textContent;
        if (key === "phone") return !!phone(value) && phone(content).includes(phone(value));
        if (key === "number") return !!digits(value) && Number(digits(content)) === Number(digits(value));
        return text(content).includes(value);
      });
      row.hidden = !matches;
      if (matches) shown++;
      else {
        const checkbox = row.querySelector(".rowcb");
        if (checkbox) checkbox.checked = false;
      }
    }
    if (master) {
      const visible = rows.filter(row => !row.hidden);
      const selected = visible.filter(row => row.querySelector(".rowcb")?.checked).length;
      master.checked = visible.length > 0 && selected === visible.length;
      master.indeterminate = selected > 0 && selected < visible.length;
    }
    result.hidden = terms.length === 0;
    result.textContent = shown === 1 ? "1 matching entry" : shown + " matching entries";
  }
  search.addEventListener("input", update);
  master?.addEventListener("change", () => {
    for (const row of rows) {
      const checkbox = row.querySelector(".rowcb");
      if (checkbox) checkbox.checked = !row.hidden && master.checked;
    }
  });
})();
</script></div>
    """
    return render(
        body,
        charity=charity,
        entries=entries,
        area="admin",
        receipts_enabled=gmn_receipts_enabled(),
        inventory=ticket_inventory(charity),
        earmark_values=earmark_values,
        earmark=earmark,
        title=f"{charity.name} – Entries"
    )

@app.route("/admin/charity/<slug>/entries/new", methods=["GET","POST"])
def admin_new_entry(slug):
    if not session.get("admin_ok"): 
        return redirect(url_for("admin_charities"))
    charity = Charity.query.filter_by(slug=slug).first_or_404()
    charity_logo = getattr(charity, "logo_data", None)
    if charity.show_in_past:
        flash("This campaign has ended. No new entries can be added.")
        return redirect(url_for("admin_charity_entries", slug=charity.slug))
    msg = None

    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip()
        phone = request.form.get("phone","").strip()
        number_raw = request.form.get("number","").strip()
        earmark_arm = (request.form.get("earmark_arm","") or "").strip() or None

        if not name:
            msg = "Name is required."
        else:
            # Use specific number if provided; otherwise auto-assign
            num = None

            if number_raw:
                try:
                    num = int(number_raw)
                    if num < 1 or num > charity.max_number:
                        msg = f"Number must be between 1 and {charity.max_number}."
                        num = None
                except ValueError:
                    msg = "Number must be an integer."
                    num = None

            if not msg:
                # If admin specified a number, try to save it once
                if num is not None:
                    try:
                        e = Entry(
                            charity_id=charity.id,
                            payment_ref=next_payment_ref(charity.id),
                            name=name,
                            email=email,
                            phone=phone,
                            number=num,
                            earmark_arm=earmark_arm
                        )
                        db.session.add(e)
                        db.session.commit()
                        return redirect(url_for("admin_charity_entries", slug=charity.slug))
                    except IntegrityError:
                        db.session.rollback()
                        msg = "That number is already taken."

                # Otherwise auto-assign with retries
                if num is None and not msg:
                    for _ in range(12):
                        candidate = assign_number(charity)
                        if not candidate:
                            msg = "No numbers available."
                            break
                        try:
                            e = Entry(
                                charity_id=charity.id,
                                payment_ref=next_payment_ref(charity.id),
                                name=name,
                                email=email,
                                phone=phone,
                                number=candidate,
                                earmark_arm=earmark_arm
                            )
                            db.session.add(e)
                            db.session.commit()
                            return redirect(url_for("admin_charity_entries", slug=charity.slug))
                        except IntegrityError:
                            db.session.rollback()
                            continue

                if not msg:
                    msg = "Tickets are selling fast — please try again."

    body = """
    <h2>Add Entry — {{ charity.name }}</h2>
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" data-safe-submit>
      <label>Name <input type="text" name="name" required></label>
      <label>Email (optional) <input type="email" name="email"></label>
      <label>Phone <input type="tel" name="phone"></label>
      <label>Earmark (optional) <input type="text" name="earmark_arm" placeholder="e.g. Youth programme"></label>
      <label>Number (leave blank to auto-assign) 
        <input type="number" name="number" min="1" max="{{ charity.max_number }}">
      </label>
      <div style="margin-top:8px">
        <button class="btn">Save</button>
        <a class="pill" href="{{ url_for('admin_charity_entries', slug=charity.slug) }}">Cancel</a>
      </div>
    </form>
    """
    return render(body, charity=charity, msg=msg, title=f"Add Entry – {charity.name}", charity_logo=charity_logo)

@app.route("/admin/charity/<slug>/entry/<int:entry_id>/edit", methods=["GET","POST"])
def admin_edit_entry(slug, entry_id):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = get_charity_or_404(slug)
    e = Entry.query.get_or_404(entry_id)
    if e.charity_id != charity.id:
        abort(403)

    msg = None

    # Earmark options for this charity (if enabled)
    earmark_opts = []
    try:
        if getattr(charity, "earmark_enabled", False) and getattr(charity, "earmark_options_json", None):
            earmark_opts = json.loads(charity.earmark_options_json or "[]") or []
    except Exception:
        earmark_opts = []

    if request.method == "POST":
        if pending_fixed_entry(e):
            abort(409, "This entry has a pending Stripe checkout.")
        e.name = request.form.get("name", e.name).strip()
        e.email = request.form.get("email", e.email).strip()
        e.phone = (request.form.get("phone", e.phone) or "").strip()

        earmark_arm = (request.form.get("earmark_arm") or "").strip() or None
        if (not earmark_arm) or (earmark_arm not in earmark_opts):
            earmark_arm = None
        e.earmark_arm = earmark_arm

        number_raw = request.form.get("number","").strip()
        if number_raw:
            try:
                newnum = int(number_raw)
                if newnum < 1 or newnum > charity.max_number:
                    msg = f"Number must be between 1 and {charity.max_number}."
                else:
                    e.number = newnum
            except ValueError:
                msg = "Number must be an integer."

        try:
            if not msg:
                db.session.commit()
                return redirect(url_for("admin_charity_entries", slug=charity.slug))
        except IntegrityError:
            db.session.rollback()
            msg = "That number is already taken."

    body = """
    <h2>Edit Entry — {{ charity.name }}</h2>
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" data-safe-submit>
      <label>Name <input type="text" name="name" value="{{ e.name }}" required></label>
      <label>Email (optional) <input type="email" name="email" value="{{ e.email }}"></label>
      <label>Phone <input type="tel" name="phone" value="{{ e.phone or '' }}"></label>
      <label>Number <input type="number" name="number" value="{{ e.number }}" min="1" max="{{ charity.max_number }}"></label>

      {% if earmark_opts and (earmark_opts|length) > 0 %}
        <label>
          Earmark (optional)
          <select name="earmark_arm">
            <option value="" {% if not e.earmark_arm %}selected{% endif %}>No earmark</option>
            {% for opt in earmark_opts %}
              <option value="{{ opt }}" {% if e.earmark_arm == opt %}selected{% endif %}>{{ opt }}</option>
            {% endfor %}
          </select>
        </label>
      {% endif %}

      <div style="margin-top:8px">
        <button class="btn">Save</button>
        <a class="pill" href="{{ url_for('admin_charity_entries', slug=charity.slug) }}">Cancel</a>
      </div>
    </form>
    """
    return render(body, charity=charity, e=e, msg=msg, earmark_opts=earmark_opts, title=f"Edit Entry – {charity.name}")

@app.post("/admin/charity/<slug>/entry/<int:entry_id>/delete")
def admin_delete_entry(slug, entry_id):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = get_charity_or_404(slug)
    e = Entry.query.get_or_404(entry_id)
    if e.charity_id != charity.id:
        abort(403)

    if pending_fixed_entry(e):
        abort(409, "This entry has a pending Stripe checkout.")
    delete_entries(Entry.query.filter_by(id=e.id))
    db.session.commit()
    return redirect(url_for("admin_charity_entries", slug=charity.slug))


@app.route("/admin/charity/<slug>/entries.csv")
def admin_charity_entries_csv(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = Charity.query.filter_by(slug=slug).first_or_404()

    flt = request.args.get("filter")
    earmark = (request.args.get("earmark") or "").strip()

    q = Entry.query.filter_by(charity_id=charity.id)

    if flt == "paid":
        q = q.filter(Entry.entries_paid.is_(True))
    elif flt == "unpaid":
        q = q.filter(Entry.entries_paid.is_(False))

    if earmark == "__none__":
        q = q.filter((Entry.earmark_arm.is_(None)) | (Entry.earmark_arm == ""))
    elif earmark:
        q = q.filter(Entry.earmark_arm == earmark)

    entries = q.order_by(Entry.id.asc()).all()

    output = io.StringIO()
    w = csv.writer(output)

    w.writerow(["id","payment_ref","name","email","phone","earmark","number","payment_intent_id","created_at","paid","paid_at","charity_slug","charity_name","donation_amount_pence"])

    for e in entries:
        w.writerow([
            e.payment_ref or "",
            e.payment_ref or "",
            e.name,
            e.email,
            e.phone,
            e.earmark_arm or "",
            e.number,
            e.payment_intent_id or "",
            e.created_at.isoformat() if e.created_at else "",
            1 if e.entries_paid else 0,
            e.entries_paid_at.isoformat() if e.entries_paid_at else "",
            charity.slug, charity.name,
            e.donation_amount_pence if e.donation_amount_pence is not None else ""
        ])

    data = output.getvalue().encode("utf-8")
    return send_file(
        io.BytesIO(data),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{slug}_entries.csv"
    )

@app.route("/admin/charity/<slug>/entries/import-csv", methods=["POST"])
def admin_charity_entries_import_csv(slug):
    if not session.get("admin_ok"):
        return redirect(url_for("admin_charities"))

    charity = Charity.query.filter_by(slug=slug).first_or_404()

    f = request.files.get("csv_file")
    if not f or not f.filename:
        flash("Please choose a CSV file to upload.")
        return redirect(url_for("admin_charity_entries", slug=slug))

    entries_url = url_for("admin_charity_entries", slug=slug)
    try:
        raw = f.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        flash("This file is not UTF-8. Save it as CSV UTF-8 or use Download Entries.")
        return redirect(entries_url)

    header = next((line for line in raw.splitlines() if line.strip()), "")
    try:
        dialect = csv.Sniffer().sniff(header, delimiters=",;\t")
    except csv.Error:
        dialect = "excel"
    reader = csv.DictReader(io.StringIO(raw.lstrip("\r\n")), dialect=dialect, strict=True)
    try:
        headings = [
            re.sub(r"[\s-]+", "_", field.strip().casefold()) for field in (reader.fieldnames or [])
        ]
        if "number" not in headings and "ticket_number" in headings:
            headings[headings.index("ticket_number")] = "number"
        if "number" not in headings or not {"name", "email"}.intersection(headings):
            flash("This CSV needs a Number or Ticket Number column and a Name or Email column. Use Download Entries, rather than Download numbers.")
            return redirect(entries_url)
        if len(set(headings)) != len(headings):
            flash("This CSV contains duplicate column headings. Use Download Entries for the correct format.")
            return redirect(entries_url)
        reader.fieldnames = headings
        rows = list(reader)
    except csv.Error:
        flash("This CSV could not be read. Check its formatting or use Download Entries.")
        return redirect(entries_url)

    def imported_ref(row):
        value = (row.get("payment_ref") or "").strip()
        if value.isascii() and value.isdecimal() and len(value) <= 10:
            ref = int(value)
            if 0 < ref <= 2_147_483_647:
                return ref
        return None

    campaign_entries = Entry.query.filter_by(charity_id=charity.id).all()
    entries_by_number = {entry.number: entry for entry in campaign_entries}
    used_refs = {entry.payment_ref for entry in campaign_entries if entry.payment_ref is not None}
    reserved_refs = {imported_ref(row) for row in rows if (row.get("charity_slug") or "").strip() in ("", slug)}
    next_ref = max(used_refs, default=0) + 1

    def allocate_ref(row):
        nonlocal next_ref
        ref = imported_ref(row)
        if ref is None or ref in used_refs:
            while next_ref in used_refs or next_ref in reserved_refs:
                next_ref += 1
            ref = next_ref
            next_ref += 1
        used_refs.add(ref)
        return ref

    def parse_date(value):
        if value:
            try:
                return datetime.fromisoformat(value.strip().removesuffix("Z"))
            except ValueError:
                pass
        return None

    imported = updated = 0
    skipped = {}

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    for row in rows:
        row_slug = (row.get("charity_slug") or "").strip()
        if row_slug and row_slug != slug:
            skip("belong to another campaign")
            continue
        if None in row:
            skip("have more fields than the header")
            continue

        number_text = (row.get("number") or "").strip()
        try:
            number = int(number_text)
        except ValueError:
            number = 0
        if not 1 <= number <= charity.max_number:
            skip(f"need a ticket number from 1 to {charity.max_number}")
            continue

        name = (row.get("name") or "").strip()
        email = (row.get("email") or "").strip()
        phone = (row.get("phone") or "").strip() or None
        earmark = (row.get("earmark") or "").strip() or None
        payment_intent_id = (row.get("payment_intent_id") or "").strip() or None
        paid = (row.get("paid") or "").strip().casefold() in ("1", "true", "yes")

        created_at = parse_date(row.get("created_at"))
        paid_at = parse_date(row.get("paid_at")) if paid else None
        raw_amount = (row.get("donation_amount_pence") or "").strip()
        donation_amount = int(raw_amount) if raw_amount.isdecimal() and len(raw_amount) <= 9 else None

        existing = entries_by_number.get(number)
        if (existing and pending_fixed_entry(existing)) or (payment_intent_id or "").startswith("pending:"):
            skip("have a pending checkout")
            continue
        if existing:
            existing.name = name or existing.name
            existing.email = email or existing.email
            if "phone" in row:
                existing.phone = phone
            if "earmark" in row:
                existing.earmark_arm = earmark
            if not existing.auto_capture_intent and not existing.ticket_order_token:
                if "payment_intent_id" in row:
                    existing.payment_intent_id = payment_intent_id
                if donation_amount is not None:
                    existing.donation_amount_pence = donation_amount
            existing.created_at = created_at or existing.created_at
            if "paid" in row:
                if existing.entries_paid_override is not None or existing.ticket_order_token or existing.auto_capture_intent:
                    existing.set_entries_paid(paid, paid_at or datetime.utcnow())
                else:
                    existing.paid = paid
                    existing.paid_at = paid_at
            if existing.payment_ref is None:
                existing.payment_ref = allocate_ref(row)
            updated += 1
        elif charity.show_in_past and row_slug != slug:
            skip("need the matching charity_slug to restore missing tickets to a past campaign")
        else:
            entry = Entry(
                charity_id=charity.id,
                payment_ref=allocate_ref(row),
                donation_amount_pence=donation_amount,
                name=name or "Unknown",
                email=email or "unknown@example.com",
                phone=phone,
                number=number,
                earmark_arm=earmark,
                created_at=created_at or datetime.utcnow(),
                paid=paid,
                paid_at=paid_at,
                payment_intent_id=payment_intent_id,
            )
            db.session.add(entry)
            entries_by_number[number] = entry
            imported += 1

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("The CSV could not be saved because an entry changed or conflicts with the import. No rows were saved. Refresh Entries and try again.")
        return redirect(entries_url)
    result = f"CSV import complete. Imported {imported}, updated {updated}, skipped {sum(skipped.values())}."
    if skipped:
        result += " Skipped rows: " + "; ".join(f"{count} {reason}" for reason, count in skipped.items()) + "."
    if not rows:
        result = "This CSV contains column headings but no entries."
    flash(result)
    return redirect(url_for("admin_charity_entries", slug=slug))

@app.route("/partner/<slug>/entries.csv")
def partner_entries_csv(slug):
    charity = partner_guard(slug)
    if not charity:
        return redirect(url_for("partner_login"))

    entries = Entry.query.filter_by(charity_id=charity.id)
    flt = request.args.get("filter")
    earmark = (request.args.get("earmark") or "").strip()
    if flt in ("paid", "unpaid"):
        entries = entries.filter(Entry.entries_paid.is_(flt == "paid"))
    if earmark == "__none__":
        entries = entries.filter((Entry.earmark_arm.is_(None)) | (Entry.earmark_arm == ""))
    elif earmark:
        entries = entries.filter(Entry.earmark_arm == earmark)
    entries = entries.order_by(Entry.id.asc()).all()
    output = io.StringIO()
    w = csv.writer(output)

    # Include earmark in export
    w.writerow(["id","payment_ref","name","email","phone","earmark","number","payment_intent_id","created_at","paid","paid_at","charity_slug","charity_name","donation_amount_pence"])

    for e in entries:
        w.writerow([
            e.payment_ref or "",
            e.payment_ref or "",
            e.name,
            e.email,
            e.phone,
            e.earmark_arm or "",
            e.number,
            e.payment_intent_id or "",
            e.created_at.isoformat() if e.created_at else "",
            1 if e.entries_paid else 0,
            e.entries_paid_at.isoformat() if e.entries_paid_at else "",
            charity.slug,
            charity.name,
            e.donation_amount_pence if e.donation_amount_pence is not None else ""
        ])

    data = output.getvalue().encode("utf-8")
    return send_file(
        io.BytesIO(data),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{slug}_entries.csv"
    )

@app.route("/admin/entry/<int:entry_id>/toggle-paid", methods=["POST"])
def toggle_paid(entry_id):
    if not (session.get("admin_ok") or session.get("partner_ok")):
        return redirect(url_for("admin_charities"))
    e = Entry.query.get_or_404(entry_id)
    is_admin = bool(session.get("admin_ok"))
    if not is_admin and not partner_guard(e.charity.slug):
        abort(403)
    desired = request.form.get("paid")
    paid = desired == "1" if desired in ("0", "1") else not e.entries_paid
    e.set_entries_paid(paid, datetime.utcnow())
    db.session.commit()
    endpoint = "admin_charity_entries" if is_admin else "partner_entries"
    entries_url = url_for(endpoint, slug=e.charity.slug)
    return entries_redirect(entries_url)


ENTRY_RECEIPT_ACTION = """
    {% if receipts_enabled and e.paid and (e.ticket_order_token or (e.donation_amount_pence or 0) > 0)
          and (e.payment_intent_id or '').startswith('pi_') %}
    <a class="pill" href="{{ url_for('entry_receipts', area=area, slug=charity.slug,
                                      entry_id=e.id, next=request.full_path) }}">Send receipts</a>
    {% endif %}
"""


@app.route("/<area>/campaign/<slug>/entries/<int:entry_id>/receipts", methods=["GET", "POST"])
def entry_receipts(area, slug, entry_id):
    if not gmn_receipts_enabled():
        abort(404)
    charity = entries_campaign(area, slug)
    entry = Entry.query.filter_by(id=entry_id, charity_id=charity.id).first_or_404()
    endpoint = "admin_charity_entries" if area == "admin" else "partner_entries"
    entries_url = url_for(endpoint, slug=slug)
    if not receipt_payment_available(entry):
        flash("Receipts are available for completed card payments.")
        return entries_redirect(entries_url)

    confirmation = session.get("entry_receipt_confirmation", {})
    if request.method == "POST":
        token = request.form.get("token", "")
        if (
            not token or confirmation.get("entry_id") != entry.id
            or not compare_digest(token.encode(), confirmation.get("token", "").encode())
        ):
            abort(403)

    order = db.session.get(TicketOrder, entry.ticket_order_token) if entry.ticket_order_token else None
    if entry.ticket_order_token and (
        not order or order.charity_id != charity.id or order.state != "paid"
        or order.payment_intent_id != entry.payment_intent_id
    ):
        abort(409)
    if order and receipt_numbers_pending(entry):
        flash("The GetMyNumber receipt is available after all ticket numbers have been shown.")
        return entries_redirect(entries_url)
    account = order.stripe_account_id if order else (entry.stripe_account_id or charity.stripe_account_id)
    if not account:
        abort(409)
    try:
        intent = stripe.PaymentIntent.retrieve(entry.payment_intent_id, expand=["latest_charge"], stripe_account=account)
    except stripe.StripeError:
        flash("The payment could not be verified. Try again later.")
        return entries_redirect(entries_url)

    recipient = receipt_recipient(entry, intent)
    charge = stripe_field(intent, "latest_charge")
    if (
        stripe_field(intent, "status") != "succeeded" or stripe_field(intent, "currency") != "gbp"
        or (stripe_field(intent, "amount_received") or 0) <= 0
        or not charge or isinstance(charge, str) or stripe_field(charge, "amount_refunded")
        or stripe_field(charge, "disputed")
    ):
        flash("Receipts are available for completed, unrefunded card payments.")
        return entries_redirect(entries_url)
    if not recipient:
        flash("This payment’s email address is outside the staging receipt test list.")
        return entries_redirect(entries_url)

    stripe_payment_url = None
    if re.fullmatch(r"acct_[A-Za-z0-9]+", account) and re.fullmatch(r"pi_[A-Za-z0-9]+", entry.payment_intent_id):
        mode_path = "" if live_stripe_mode() else "/test"
        stripe_payment_url = f"https://dashboard.stripe.com/{account}{mode_path}/payments/{entry.payment_intent_id}"
    if request.method == "POST":
        if request.form.get("receipt") != "gmn":
            abort(400)
        try:
            send_site_email(entrant_receipt_payload(entry, intent, recipient, order=order),
                            f"manual-gmn-receipt-{token}")
        except (URLError, ValueError):
            app.logger.warning("Receipt email delivery failed")
            flash("The GetMyNumber receipt could not be sent. Retry from this page.")
        else:
            session.pop("entry_receipt_confirmation", None)
            flash("GetMyNumber receipt email sent.")
            return entries_redirect(entries_url)
    else:
        token = uuid4().hex
        session["entry_receipt_confirmation"] = {"entry_id": entry.id, "token": token}

    next_url = request.args.get("next", "")
    if next_url.split("?", 1)[0] != entries_url:
        next_url = entries_url
    return render("""
    <style>
      .receipt-send-page{max-width:760px;margin-inline:auto;padding:clamp(18px,4vw,32px)}
      .receipt-send-page .admin-edit-header{margin-bottom:24px}
      .receipt-send-page h1{font-size:clamp(23px,4vw,30px);line-height:1.2}
      .receipt-send-page .receipt-details{
        display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);gap:16px;
        margin:0;padding:16px;background:var(--card-2);border:1px solid var(--border);border-radius:var(--radius-sm)
      }
      .receipt-send-page dt{font-size:13px;color:var(--muted);font-weight:700;margin-bottom:5px}
      .receipt-send-page dd{margin:0;font-weight:700;line-height:1.45;overflow-wrap:anywhere}
      .receipt-send-page .receipt-order-note{margin-top:12px;color:var(--muted);font-size:14px;line-height:1.5}
      .receipt-send-page .receipt-actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:24px}
      .receipt-send-page .receipt-action{
        display:flex;flex-direction:column;align-items:flex-start;gap:10px;min-width:0;
        border:1px solid var(--border);border-radius:var(--radius-sm);padding:16px;margin:0
      }
      .receipt-send-page .receipt-action:only-child{grid-column:1/-1}
      .receipt-send-page .receipt-action h2{margin:0;font-size:17px;line-height:1.3}
      .receipt-send-page .receipt-action p{color:var(--muted);font-size:14px;line-height:1.55;flex:1}
      .receipt-send-page .receipt-action .btn{width:100%;min-height:44px;text-align:center;font-weight:700}
      @media(max-width:560px){
        .receipt-send-page .receipt-details,.receipt-send-page .receipt-actions{grid-template-columns:1fr}
        .receipt-send-page .admin-edit-header{margin-bottom:18px}
        .receipt-send-page .receipt-actions{margin-top:18px;gap:12px}
      }
    </style>
    <header class="admin-edit-header">
      <div>
        <h1>Send receipts</h1>
        <p class="muted">{{ charity.name }} · Ticket #{{ entry.number }}</p>
      </div>
      <a class="pill" href="{{ next_url }}">← Back to entries</a>
    </header>

    <dl class="summary-list receipt-facts"><dt>Name</dt><dd>{{ entry.name }}</dd><dt>Email</dt><dd>{{ entry.email or "—" }}</dd><dt>Phone</dt><dd>{{ entry.phone or "—" }}</dd><dt>Amount paid</dt><dd>£{{ paid_amount }}</dd><dt>Send to</dt><dd>{{ recipient }}</dd></dl>
    {% if order %}<p class="receipt-order-note">Each receipt covers all {{ order.quantity }} tickets in this payment.</p>{% endif %}

    <div class="receipt-actions">
      <form method="post" class="receipt-action" data-safe-submit>
        <input type="hidden" name="token" value="{{ token }}">
        
        <button class="btn" type="submit" name="receipt" value="gmn">Send GetMyNumber receipt</button>
      </form>
      {% if stripe_payment_url %}
        <section class="receipt-action">
          
          <p>Use Receipt history in Stripe to email the official receipt.</p>
          <a class="btn outline" href="{{ stripe_payment_url }}" target="_blank" rel="noopener noreferrer">Open payment in Stripe ↗</a>
        </section>
      {% endif %}
    </div>
    """, title="Send receipts", page_class="receipt-send-page", charity=charity, entry=entry,
        recipient=recipient, paid_amount=format_pounds(stripe_field(intent, "amount_received")), order=order,
        stripe_payment_url=stripe_payment_url, token=token, next_url=next_url), 200, {"Cache-Control": "no-store"}


def entries_redirect(entries_url):
    next_url = request.args.get("next", "")
    if next_url.split("?", 1)[0] == entries_url:
        return redirect(next_url)
    return redirect(entries_url)

@app.route("/admin/charity/<slug>/entries/bulk", methods=["POST"])
def admin_bulk_entries(slug):
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    charity = Charity.query.filter_by(slug=slug).first_or_404()
    ids = request.form.getlist("ids"); action = request.form.get("action")
    if not ids or not action: return entries_redirect(url_for("admin_charity_entries", slug=slug))
    q = Entry.query.filter(Entry.charity_id == charity.id, Entry.id.in_(ids))
    if action in ("mark_paid", "mark_unpaid"):
        now = datetime.utcnow()
        for e in q.all():
            e.set_entries_paid(action == "mark_paid", now)
        db.session.commit()
    elif action == "delete":
        delete_entries(mutable_entries(q))
        db.session.commit()
    return entries_redirect(url_for("admin_charity_entries", slug=slug))

# ====== ADMIN: PARTNER USERS ==================================================

@app.route("/admin/charity/<slug>/users", methods=["GET","POST"])
def admin_charity_users(slug):
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    charity = Charity.query.filter_by(slug=slug).first_or_404()
    msg = None
    if request.method == "POST":
        uname = request.form.get("username","").strip().lower()
        pw = request.form.get("password","").strip()
        if not uname or not pw:
            msg = "Username and password required."
        elif CharityUser.query.filter_by(charity_id=charity.id, username=uname).first():
            msg = "Username already exists for this charity."
        else:
            u = CharityUser(charity_id=charity.id, username=uname)
            u.set_password(pw); db.session.add(u); db.session.commit()
            msg = "User created."
    users = CharityUser.query.filter_by(charity_id=charity.id).order_by(CharityUser.username.asc()).all()
    body = """
    <h2>Users — {{ charity.name }}</h2>
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" style="margin-bottom:12px" data-safe-submit>
      <label>Username <input type="text" name="username" required></label>
      <label>Password <input type="password" name="password" required></label>
      <div style="margin-top:8px"><button class="btn">Create User</button></div>
    </form>
    <table class="records-table" role="table">
      <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Username</th><th scope="col" role="columnheader">Actions</th></tr></thead>
      <tbody role="rowgroup">
        {% for u in users %}
          <tr role="row">
            <td role="cell" data-label="Username">{{ u.username }}</td>
            <td class="record-actions" role="cell">
              <form method="post" action="{{ url_for('admin_delete_user', slug=charity.slug, uid=u.id) }}" style="display:inline" onsubmit="return confirm('Delete user {{ u.username }}?')">
                <button class="btn danger small" type="submit">Delete</button>
              </form>
            </td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
    <p><a class="pill" href="{{ url_for('admin_charities') }}">← Back</a></p>
    """
    return render(body, charity=charity, users=users, msg=msg, title=f"Users – {charity.name}")

@app.route("/admin/charity/<slug>/users/<int:uid>/delete", methods=["POST"])
def admin_delete_user(slug, uid):
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    charity = Charity.query.filter_by(slug=slug).first_or_404()
    u = CharityUser.query.get_or_404(uid)
    if u.charity_id != charity.id: abort(403)
    db.session.delete(u); db.session.commit()
    return redirect(url_for("admin_charity_users", slug=slug))

# ====== PARTNER AREA ==========================================================

@app.route("/partner/login", methods=["GET","POST"])
def partner_login():
    msg = None
    if request.method == "POST":
        charity_name = " ".join(request.form.get("charity_name", "").casefold().split())
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "").strip()
        matching_users = (
            db.session.query(CharityUser, Charity)
            .join(Charity, Charity.id == CharityUser.charity_id)
            .filter(CharityUser.username == username)
            .all()
        )
        authenticated = [
            charity for user, charity in matching_users
            if " ".join(charity.name.casefold().split()) == charity_name and user.check_password(password)
        ]
        if len(authenticated) == 1:
            charity = authenticated[0]
            session.clear()
            session.permanent = True
            session["partner_ok"] = True
            session["partner_slug"] = charity.slug
            session["partner_charity_id"] = charity.id
            session["partner_username"] = username
            return redirect(url_for("partner_entries", slug=charity.slug))
        if authenticated:
            msg = "More than one campaign matches these details. Ask your administrator for a campaign-specific username."
        else:
            msg = "Check your campaign name, username and password."
    body = """
    <header class="page-intro login-heading"><div class="shell"><h1>Partner <span class="accent">Log In</span></h1><p class="lede">Manage entries for your charity campaign.</p></div></header><section class="shell narrow section">
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" data-safe-submit class="panel stack">
      <label>Campaign name <input type="text" name="charity_name" required></label>
      <label>Username <input type="text" name="username" required></label>
      <label>Password <input type="password" name="password" required></label>
      <div style="margin-top:8px"><button class="btn">Log In</button> <a href="{{ url_for('home') }}">Back to home</a></div>
    </form>
    </section>
    """
    return render(body, msg=msg, title="Partner Login")

@app.route("/partner/logout")
def partner_logout():
    session.pop("partner_ok", None)
    session.pop("partner_slug", None)
    session.pop("partner_charity_id", None)
    session.pop("partner_username", None)
    flash("Logged out.")
    return redirect(url_for("partner_login"))

@app.route("/partner/<slug>/entries")
def partner_entries(slug):
    charity = partner_guard(slug)
    if not charity: return redirect(url_for("partner_login"))

    charity_logo = getattr(charity, "logo_data", None) 

    connect = get_connect_status(getattr(charity, "stripe_account_id", None))
    status = (getattr(charity, "campaign_status", "live") or "live").strip()

    flt = request.args.get("filter")
    earmark_values = campaign_earmark_values(charity)
    earmark = (request.args.get("earmark") or "").strip() if earmark_values else ""

    q = Entry.query.filter_by(charity_id=charity.id)

    if flt == "paid":
        q = q.filter(Entry.entries_paid.is_(True))
    elif flt == "unpaid":
        q = q.filter(Entry.entries_paid.is_(False))

    # Earmark filter
    # - earmark="__none__" means entries with no earmark
    # - otherwise filter exact match
    if earmark == "__none__":
        q = q.filter((Entry.earmark_arm.is_(None)) | (Entry.earmark_arm == ""))
    elif earmark:
        q = q.filter(Entry.earmark_arm == earmark)

    entries = q.order_by(Entry.id.desc()).all()
    total_entries = Entry.query.filter_by(charity_id=charity.id).count()

    body = """
    
    <div class="row" style="margin:10px 0 12px 0; gap:8px;">
      <span class="badge">Campaign: <strong style="margin-left:6px">{{ status }}</strong></span>

      {% if connect and connect.ok %}
        {% if connect.charges_enabled and connect.payouts_enabled %}
          <span class="badge ok">Stripe: Enabled</span>
        {% else %}
          <span class="badge warn">Stripe: Not fully enabled</span>
        {% endif %}
      {% else %}
        <span class="badge danger">Stripe: Not connected</span>
      {% endif %}
    </div>
    <p class="muted">Total: {{ entries|length }}</p>
    <div class="entry-summary">
      <div>Tickets sold<strong>{{ inventory.sold }}</strong></div>
      <div>Tickets left<strong>{{ inventory.available|length }}</strong></div>
    </div>
<div class="panel stack entries-table-panel"><div class="entries-topline"><details class="entry-search">
  <summary class="btn small alt">Search Entries</summary>
  <div class="entry-search-fields">
    <label>Name<input type="search" data-entry-search="name" autocomplete="off"></label>
    <label>Email<input type="search" data-entry-search="email" autocomplete="off"></label>
    <label>Phone<input type="search" data-entry-search="phone" autocomplete="off" inputmode="tel"></label>
    <label>Ticket number<input type="search" data-entry-search="number" autocomplete="off" inputmode="numeric"></label>
  </div>
  <p class="muted entry-search-result" role="status" hidden></p>
</details><div class="cluster entries-top-actions"><a class="btn small alt" href="{{ url_for('partner_entries_csv', slug=charity.slug, filter=request.args.get('filter',''), earmark=earmark) }}">Download Entries</a><a class="btn small alt" href="{{ url_for('campaign_inventory', area=area, slug=charity.slug) }}">View numbers</a>
{% if area == 'admin' or charity.partner_dashboard_enabled %}
        <a class="btn small live-dashboard-link" href="{{ url_for('live_dashboard', area=area, slug=charity.slug) }}" target="_blank" rel="noopener">Live dashboard</a>
      {% endif %}</div></div><div class="cluster entry-toolbar entry-actions"><div class="cluster"><a class="btn small alt" href="{{ url_for('partner_entries', slug=charity.slug) }}">All</a><a class="btn small alt" href="{{ url_for('partner_entries', slug=charity.slug, filter='paid', earmark=earmark) }}">Paid</a><a class="btn small alt" href="{{ url_for('partner_entries', slug=charity.slug, filter='unpaid', earmark=earmark) }}">Unpaid</a>{% if not charity.show_in_past %}<a class="btn small alt" href="{{ url_for('partner_new_entry', slug=charity.slug) }}">Add Entry</a>{% endif %}</div></div>

    {% if earmark_values %}
    <form method="get" class="entry-filter" action="{{ url_for('partner_entries', slug=charity.slug) }}">
      <input type="hidden" name="filter" value="{{ request.args.get('filter','') }}">
      <label style="max-width:260px;">
        Earmark filter
        <select name="earmark">
          <option value="" {% if not earmark %}selected{% endif %}>All earmarks</option>
          <option value="__none__" {% if earmark=='__none__' %}selected{% endif %}>No earmark</option>
          {% for opt in earmark_values %}
            <option value="{{ opt }}" {% if earmark==opt %}selected{% endif %}>{{ opt }}</option>
          {% endfor %}
        </select>
      </label>
      <button class="pill" type="submit">Apply</button>
      {% if earmark %}
        <a class="pill" href="{{ url_for('partner_entries', slug=charity.slug, filter=request.args.get('filter','')) }}">Clear</a>
      {% endif %}
    </form>
    {% endif %}


    <form method="post" action="{{ url_for('partner_bulk_entries', slug=charity.slug, next=request.full_path) }}">
      <div class="cluster entry-bulk-actions">
        <button class="btn small alt" type="submit" name="action" value="mark_paid">Mark selected paid</button>
        <button class="btn small alt" type="submit" name="action" value="mark_unpaid">Unmark</button>
        <button class="btn danger small" type="submit" name="action" value="delete"
                onclick="return confirm('Delete selected entries?')">Delete</button>
      </div>

      <p id="entry-table-hint" class="muted entry-table-hint">Swipe across the table to see all columns and actions.</p>
      <div class="entry-table-scroll" tabindex="0" role="region" aria-label="Campaign entries" aria-describedby="entry-table-hint">
      <table class="records-table entry-records-table" role="table">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader" class="record-selection"><label><input type="checkbox" aria-label="Select all entries" ></label></th>
          <th scope="col" role="columnheader">ID</th><th scope="col" role="columnheader">Name</th><th scope="col" role="columnheader">Email</th><th scope="col" role="columnheader">Phone</th>{% if earmark_values %}<th scope="col" role="columnheader">Earmark</th>{% endif %}
          <th scope="col" role="columnheader">No.</th><th scope="col" role="columnheader">Created</th><th scope="col" role="columnheader">Paid</th><th scope="col" role="columnheader">Actions</th>
        </tr></thead>
        <tbody role="rowgroup">
        {% for e in entries %}
          <tr role="row">
            <td class="record-selection" role="cell"><input class="rowcb" type="checkbox" aria-label="Select ticket {{ e.number }}" name="ids" value="{{ e.id }}"></td>
            <td role="cell" data-label="ID">{{ e.payment_ref }}</td>
            <td role="cell" data-label="Name">{{ e.name }}</td>
            <td role="cell" data-label="Email">{{ e.email }}</td>
            <td role="cell" data-label="Phone">{{ e.phone }}</td>
            {% if earmark_values %}<td class="muted" role="cell" data-label="Earmark">{{ e.earmark_arm or "" }}</td>{% endif %}
            <td role="cell" data-label="Number"><strong>#{{ e.number }}</strong></td>
            <td role="cell" data-label="Created">{{ e.created_at.strftime("%Y-%m-%d %H:%M") if e.created_at else "" }}</td>
            <td role="cell" data-label="Paid">{{ "Yes" if e.entries_paid else "No" }}</td>
            <td class="record-actions" role="cell">
              <!-- IMPORTANT: no nested forms inside the big bulk form -->
              <button
                class="pill"
                type="submit"
                formmethod="post"
                name="paid" value="{{ '0' if e.entries_paid else '1' }}"
                formaction="{{ url_for('toggle_paid', entry_id=e.id, next=request.full_path) }}"
              >
                {{ "Unmark" if e.entries_paid else "Mark paid" }}
              </button>

              <a class="pill" href="{{ url_for('partner_edit_entry', slug=charity.slug, entry_id=e.id) }}">Edit</a>
                """ + ENTRY_RECEIPT_ACTION + """

              <button
                class="btn danger small"
                type="submit"
                formmethod="post"
                formaction="{{ url_for('partner_delete_entry', slug=charity.slug, entry_id=e.id) }}"
                onclick="return confirm('Delete this entry?')"
              >
                Delete
              </button>
            </td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      </div>
    </form><script>
(() => {
  const panel = document.querySelector(".entries-table-panel");
  const search = panel.querySelector(".entry-search");
  const controls = [...search.querySelectorAll("[data-entry-search]")];
  const rows = [...panel.querySelectorAll(".entry-records-table tbody tr")];
  const master = panel.querySelector(".entry-records-table thead input[type=checkbox]");
  const result = search.querySelector(".entry-search-result");
  const text = value => value.trim().toLowerCase();
  const digits = value => value.replace(/[^0-9]/g, "");
  const phone = value => digits(value).replace(/^(?:0044|44)(?=[0-9]{10}$)/, "0");
  const cells = {name:"Name", email:"Email", phone:"Phone", number:"Number"};
  function update() {
    const terms = controls.map(input => [input.dataset.entrySearch, text(input.value)]).filter(([,value]) => value);
    let shown = 0;
    for (const row of rows) {
      const matches = terms.every(([key,value]) => {
        const cell = row.querySelector('[data-label="' + cells[key] + '"]');
        if (!cell) return false;
        const content = cell.textContent;
        if (key === "phone") return !!phone(value) && phone(content).includes(phone(value));
        if (key === "number") return !!digits(value) && Number(digits(content)) === Number(digits(value));
        return text(content).includes(value);
      });
      row.hidden = !matches;
      if (matches) shown++;
      else {
        const checkbox = row.querySelector(".rowcb");
        if (checkbox) checkbox.checked = false;
      }
    }
    if (master) {
      const visible = rows.filter(row => !row.hidden);
      const selected = visible.filter(row => row.querySelector(".rowcb")?.checked).length;
      master.checked = visible.length > 0 && selected === visible.length;
      master.indeterminate = selected > 0 && selected < visible.length;
    }
    result.hidden = terms.length === 0;
    result.textContent = shown === 1 ? "1 matching entry" : shown + " matching entries";
  }
  search.addEventListener("input", update);
  master?.addEventListener("change", () => {
    for (const row of rows) {
      const checkbox = row.querySelector(".rowcb");
      if (checkbox) checkbox.checked = !row.hidden && master.checked;
    }
  });
})();
</script></div>
    """
    return render(
        body,
        charity=charity,
        entries=entries,
        area="partner",
        receipts_enabled=gmn_receipts_enabled(),
        inventory=ticket_inventory(charity),
        connect=connect,
        status=status,
        total_entries=total_entries,
        earmark_values=earmark_values,
        earmark=earmark,
        title=f"{charity.name} – Entries"
    )


@app.route("/partner/<slug>/entries/new", methods=["GET","POST"])
def partner_new_entry(slug):
    charity = partner_guard(slug)
    if not charity: return redirect(url_for("partner_login"))
    if charity.show_in_past:
        flash("This campaign has ended. No new entries can be added.")
        return redirect(url_for("partner_entries", slug=charity.slug))
    msg = None
    # Earmark options for this charity (if enabled)
    earmark_opts = []
    try:
        if getattr(charity, "earmark_enabled", False) and getattr(charity, "earmark_options_json", None):
            earmark_opts = json.loads(charity.earmark_options_json or "[]") or []
    except Exception:
        earmark_opts = []

    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip()
        phone = request.form.get("phone","").strip()
        number_raw = request.form.get("number","").strip()
        earmark_arm = (request.form.get("earmark_arm") or "").strip() or None
        if (not earmark_arm) or (earmark_arm not in earmark_opts):
            earmark_arm = None

        if not name:
            msg = "Name is required."
        else:
            if number_raw:
                try:
                    num = int(number_raw)
                    if num < 1 or num > charity.max_number: msg = f"Number must be between 1 and {charity.max_number}."
                except ValueError:
                    msg = "Number must be an integer."; num = None
            else:
                taken = {n for (n,) in db.session.query(Entry.number).filter(Entry.charity_id==charity.id).all()}
                avail = [i for i in range(1, charity.max_number+1) if i not in taken]
                num = random.choice(avail) if avail else None
                if not num: msg = "No numbers available."
            if not msg and num is not None:
                try:
                    e = Entry(
                        charity_id=charity.id,
                        payment_ref=next_payment_ref(charity.id),
                        name=name,
                        email=email,
                        phone=phone,
                        number=num,
                        earmark_arm=earmark_arm
                    )
                    db.session.add(e); db.session.commit()
                    return redirect(url_for("partner_entries", slug=charity.slug))
                except IntegrityError:
                    db.session.rollback(); msg = "That number is already taken."
    body = """
    <h2>Add Entry — {{ charity.name }}</h2>
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" data-safe-submit>
      <label>Name <input type="text" name="name" required></label>
      <label>Email (optional) <input type="email" name="email"></label>
      <label>Phone <input type="tel" name="phone"></label>
      <label>Number (leave blank to auto-assign) <input type="number" name="number" min="1" max="{{ charity.max_number }}"></label>
      {% if earmark_opts and (earmark_opts|length) > 0 %}
        <label>
          Earmark (optional)
          <select name="earmark_arm">
            <option value="">No earmark</option>
            {% for opt in earmark_opts %}
              <option value="{{ opt }}">{{ opt }}</option>
            {% endfor %}
          </select>
        </label>
      {% endif %}
      <div style="margin-top:8px"><button class="btn">Save</button> <a class="pill" href="{{ url_for('partner_entries', slug=charity.slug) }}">Cancel</a></div>
    </form>
    """
    return render(body, charity=charity, msg=msg, earmark_opts=earmark_opts, title=f"Add Entry – {charity.name}")

@app.route("/partner/<slug>/entry/<int:entry_id>/edit", methods=["GET","POST"])
def partner_edit_entry(slug, entry_id):
    charity = partner_guard(slug)
    if not charity: return redirect(url_for("partner_login"))
    e = Entry.query.get_or_404(entry_id)
    if e.charity_id != charity.id: abort(403)
    msg = None
    # Earmark options for this charity (if enabled)
    earmark_opts = []
    try:
        if getattr(charity, "earmark_enabled", False) and getattr(charity, "earmark_options_json", None):
            earmark_opts = json.loads(charity.earmark_options_json or "[]") or []
    except Exception:
        earmark_opts = []
    if request.method == "POST":
        if pending_fixed_entry(e):
            abort(409, "This entry has a pending Stripe checkout.")
        e.name = request.form.get("name", e.name).strip()
        e.email = request.form.get("email", e.email).strip()
        e.phone = (request.form.get("phone", e.phone) or "").strip()
        earmark_arm = (request.form.get("earmark_arm") or "").strip() or None
        if (not earmark_arm) or (earmark_arm not in earmark_opts):
            earmark_arm = None
        e.earmark_arm = earmark_arm
        number_raw = request.form.get("number","").strip()
        if number_raw:
            try:
                newnum = int(number_raw)
                if newnum < 1 or newnum > charity.max_number:
                    msg = f"Number must be between 1 and {charity.max_number}."
                else:
                    e.number = newnum
            except ValueError:
                msg = "Number must be an integer."
        try:
            if not msg:
                db.session.commit()
                return redirect(url_for("partner_entries", slug=charity.slug))
        except IntegrityError:
            db.session.rollback(); msg = "That number is already taken."
    body = """
    <h2>Edit Entry — {{ charity.name }}</h2>
    {% if msg %}<div style="margin:6px 0;color:#ffd29f">{{ msg }}</div>{% endif %}
    <form method="post" data-safe-submit>
      <label>Name <input type="text" name="name" value="{{ e.name }}" required></label>
      <label>Email (optional) <input type="email" name="email" value="{{ e.email }}"></label>
      <label>Phone <input type="tel" name="phone" value="{{ e.phone or '' }}"></label>
      <label>Number <input type="number" name="number" value="{{ e.number }}" min="1" max="{{ charity.max_number }}"></label>
      {% if earmark_opts and (earmark_opts|length) > 0 %}
        <label>
          Earmark (optional)
          <select name="earmark_arm">
            <option value="" {% if not e.earmark_arm %}selected{% endif %}>No earmark</option>
            {% for opt in earmark_opts %}
              <option value="{{ opt }}" {% if e.earmark_arm == opt %}selected{% endif %}>{{ opt }}</option>
            {% endfor %}
          </select>
        </label>
      {% endif %}
      <div style="margin-top:8px"><button class="btn">Save</button> <a class="pill" href="{{ url_for('partner_entries', slug=charity.slug) }}">Cancel</a></div>
    </form>
    """
    return render(body, charity=charity, e=e, msg=msg, earmark_opts=earmark_opts, title=f"Edit Entry – {charity.name}")

@app.route("/partner/<slug>/entry/<int:entry_id>/delete", methods=["POST"])
def partner_delete_entry(slug, entry_id):
    charity = partner_guard(slug)
    if not charity: return redirect(url_for("partner_login"))
    e = Entry.query.get_or_404(entry_id)
    if e.charity_id != charity.id: abort(403)
    if pending_fixed_entry(e):
        abort(409, "This entry has a pending Stripe checkout.")
    delete_entries(Entry.query.filter_by(id=e.id)); db.session.commit()
    return redirect(url_for("partner_entries", slug=charity.slug))

@app.route("/partner/<slug>/entries/bulk", methods=["POST"])
def partner_bulk_entries(slug):
    charity = partner_guard(slug)
    if not charity: return redirect(url_for("partner_login"))
    ids = request.form.getlist("ids"); action = request.form.get("action")
    if not ids or not action: return entries_redirect(url_for("partner_entries", slug=slug))
    q = Entry.query.filter(Entry.charity_id == charity.id, Entry.id.in_(ids))
    if action in ("mark_paid", "mark_unpaid"):
        now = datetime.utcnow()
        for e in q.all():
            e.set_entries_paid(action == "mark_paid", now)
        db.session.commit()
    elif action == "delete":
        delete_entries(mutable_entries(q))
        db.session.commit()
    return entries_redirect(url_for("partner_entries", slug=slug))

# ====== (Optional) MANUAL MIGRATION ==========================================

@app.route("/admin/migrate")
def admin_migrate():
    if not session.get("admin_ok"): return redirect(url_for("admin_charities"))
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE entry ADD COLUMN paid BOOLEAN DEFAULT 0")
    except Exception as e:
        print("paid column:", e)
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE entry ADD COLUMN paid_at DATETIME")
    except Exception as e:
        print("paid_at column:", e)
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE charity ADD COLUMN draw_at DATETIME")
    except Exception as e:
        print("draw_at column:", e)
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE charity ADD COLUMN is_live BOOLEAN DEFAULT 1")
    except Exception as e:
        print("is_live column:", e)
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE charity ADD COLUMN logo_data TEXT")
    except Exception as e:
        print("logo_data column:", e)
    try:
        with db.engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE charity ADD COLUMN campaign_status VARCHAR(20) DEFAULT 'live'")
    except Exception as e:
        print("campaign_status column:", e)
    # Auto-migrate charity table (draw_at / is_live) if missing
    try:
        insp = inspect(db.engine)
        charity_cols = {c['name'] for c in insp.get_columns('charity')}
        with db.engine.begin() as conn:
            if 'draw_at' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN draw_at DATETIME"))
            if 'campaign_status' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN campaign_status VARCHAR(20) DEFAULT 'live'"))
            if 'is_live' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN is_live BOOLEAN DEFAULT 1"))
            if 'logo_data' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN logo_data TEXT"))
            if 'free_entry_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN free_entry_enabled BOOLEAN DEFAULT 0"))
            if 'postal_entry_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN postal_entry_enabled BOOLEAN DEFAULT 0"))
            if 'optional_donation_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN optional_donation_enabled BOOLEAN DEFAULT 0"))
            if 'continue_without_donating_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN continue_without_donating_enabled BOOLEAN DEFAULT 0"))
            if 'skill_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_enabled BOOLEAN DEFAULT 0"))
            if 'stripe_account_id' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN stripe_account_id VARCHAR(255)"))
            if 'skill_question' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_question TEXT"))
            if 'skill_image_data' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_image_data TEXT"))
            if 'skill_answers_json' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_answers_json TEXT"))
            if 'skill_correct_answer' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_correct_answer TEXT"))
            if 'skill_display_count' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN skill_display_count INTEGER DEFAULT 4"))
            insp2 = inspect(db.engine)
            entry_cols2 = {c['name'] for c in insp2.get_columns('entry')}
            with db.engine.begin() as conn2:
                if 'hold_amount_pence' not in entry_cols2:
                    conn2.execute(text("ALTER TABLE entry ADD COLUMN hold_amount_pence INTEGER"))
            if "home_rank" not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN home_rank INTEGER DEFAULT 0"))
            if "page_about" not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN page_about TEXT"))
            if 'show_in_past' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN show_in_past BOOLEAN DEFAULT 0"))

    except Exception as e:
        print("Charity auto-migration check failed:", e)
    return "Migration attempted. Go back to Entries and refresh."

def migrate_campaign_features():
    # Add nullable payment fields and opt-in campaign fields before reading models.
    columns = {
        "charity": {
            "partner_dashboard_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
            "campaign_terms_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
            "campaign_terms_html": "TEXT",
            "extra_skill_questions_json": "TEXT",
            "auto_capture_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
            "winner_name": "VARCHAR(160)",
            "max_tickets_per_order": "INTEGER NOT NULL DEFAULT 1",
            "charity_receipt_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
            "charity_receipt_email": "VARCHAR(254)",
            "entrant_receipt_message": "TEXT",
            "hide_ticket_sales": "BOOLEAN NOT NULL DEFAULT FALSE",
        },
        "entry": {
            "donation_amount_pence": "INTEGER",
            "auto_capture_intent": "VARCHAR(255)",
            "ticket_order_token": "VARCHAR(32) REFERENCES ticket_order(token)",
            "number_display_pending": "BOOLEAN NOT NULL DEFAULT FALSE",
            "entries_paid_override": "BOOLEAN",
            "entries_paid_override_at": "TIMESTAMP",
        },
    }
    with db.engine.begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        elif conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(435216803)"))
        inspector = inspect(conn)
        for table, additions in columns.items():
            existing = {column["name"] for column in inspector.get_columns(table)}
            for name, definition in additions.items():
                if name not in existing:
                    conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
            if table == "entry" and "number_display_pending" not in existing:
                conn.exec_driver_sql(
                    "UPDATE entry SET number_display_pending = TRUE WHERE ticket_order_token IN "
                    "(SELECT token FROM ticket_order WHERE state = 'reserved') "
                    "OR (ticket_order_token IS NULL AND payment_intent_id LIKE 'pending:%')"
                )
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_entry_auto_capture ON entry (auto_capture_intent)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_entry_ticket_order_token ON entry (ticket_order_token)"
        )
        missing = conn.execute(text(
            "SELECT id, charity_id FROM entry WHERE payment_ref IS NULL ORDER BY charity_id, id"
        )).all()
        if missing:
            last = dict(conn.execute(text(
                "SELECT charity_id, MAX(payment_ref) FROM entry GROUP BY charity_id"
            )).all())
            for entry_id, charity_id in missing:
                last[charity_id] = (last[charity_id] or 0) + 1
                conn.execute(text("UPDATE entry SET payment_ref=:ref WHERE id=:id"),
                             {"ref": last[charity_id], "id": entry_id})


# ====== DB INIT / SEED ========================================================

class CampaignArtworkParser(HTMLParser):
    """Read the public logo and poster for each campaign card."""

    def __init__(self):
        super().__init__()
        self.artwork = {}
        self.card = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "article" and attrs.get("class") == "cause-tile":
            self.card = {}
        if self.card is None:
            return
        if tag == "img" and (attrs.get("src") or "").startswith("data:image/"):
            field = "poster_data" if attrs.get("alt", "").endswith(" poster") else "logo_data"
            self.card[field] = attrs["src"]
        if tag == "a" and (attrs.get("href") or "").startswith("/"):
            self.artwork[attrs["href"].strip("/")] = self.card

    def handle_endtag(self, tag):
        if tag == "article":
            self.card = None


def seed_staging_campaign_catalogue():
    """Restore the public campaign snapshot when the staging database starts empty."""
    if not staging_checkout_qa_enabled():
        return

    snapshot = Path(__file__).with_name("staging_campaign_catalogue.json")
    campaigns = json.loads(snapshot.read_text(encoding="utf-8"))
    existing = {campaign.slug: campaign for campaign in Charity.query.all()}
    campaigns = [row for row in campaigns if row["slug"] not in existing]
    if not campaigns:
        return

    try:
        artwork_request = Request(
            "https://getmynumber.onrender.com/", headers={"User-Agent": "GetMyNumber staging catalogue"}
        )
        with urlopen(artwork_request, timeout=15) as response:
            parser = CampaignArtworkParser()
            parser.feed(response.read(24 * 1024 * 1024).decode("utf-8"))
        for row in campaigns:
            slug = row["slug"]
            images = parser.artwork.setdefault(slug, {})
            for field, route in (("logo_data", "campaign-logo"), ("poster_data", "campaign-poster")):
                if field in images:
                    continue
                image_request = Request(
                    f"https://getmynumber.onrender.com/{route}/{slug}",
                    headers={"User-Agent": "GetMyNumber staging catalogue"},
                )
                with urlopen(image_request, timeout=8) as image:
                    mime = image.headers.get_content_type()
                    raw = image.read(12 * 1024 * 1024 + 1)
                if mime not in {"image/png", "image/jpeg", "image/gif", "image/webp"} or not 0 < len(raw) <= 12 * 1024 * 1024:
                    raise ValueError("Missing catalogue artwork")
                images[field] = f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"
    except (OSError, ValueError) as exc:
        app.logger.warning("Staging catalogue artwork could not be loaded (%s)", type(exc).__name__)
        return

    for row in campaigns:
        charity = Charity(slug=row["slug"])
        db.session.add(charity)
        charity.name = row["name"]
        charity.donation_url = row["donation_url"]
        charity.max_number = row["max_number"]
        charity.draw_at = datetime.fromisoformat(row["draw_at"]) if row["draw_at"] else None
        charity.tile_about = row["tile_about"]
        charity.page_about = row["page_about"]
        charity.home_rank = row["home_rank"]
        charity.prizes_json = json.dumps(row["prizes"])
        charity.logo_data = parser.artwork[charity.slug]["logo_data"]
        charity.poster_data = parser.artwork[charity.slug]["poster_data"]
        charity.campaign_status = "sold_out"
        charity.show_in_past = True
        charity.is_live = False
        charity.is_sold_out = True
        charity.is_coming_soon = False
        db.session.flush()

        occupied = set(range(1, charity.max_number + 1)) - set(available_numbers(charity))
        # Anonymous fixture rows reproduce the public count without importing payments or entrants.
        for number in range(1, row["claimed"] + 1):
            if number not in occupied:
                db.session.add(Entry(
                    charity_id=charity.id, number=number, name="Staging ticket placeholder",
                    email="staging-placeholder@example.invalid",
                ))

    db.session.commit()
    logging.getLogger("gunicorn.error").info("Loaded %s public campaigns into staging", len(campaigns))


def seed_staging_checkout_qa():
    if not staging_checkout_qa_enabled():
        return

    account_id = os.getenv("STAGING_CHECKOUT_QA_STRIPE_ACCOUNT_ID", "").strip()
    connected_id = None
    if account_id.startswith("acct_"):
        try:
            client = stripe.StripeClient(
                STRIPE_SECRET_KEY, http_client=stripe.RequestsClient(timeout=5), max_network_retries=0
            )
            account = client.v1.accounts.retrieve(account_id)
            if account.charges_enabled:
                connected_id = account.id
        except stripe.StripeError as exc:
            app.logger.warning("Staging Checkout QA sandbox lookup failed (%s)", type(exc).__name__)

    campaign = Charity.query.filter_by(slug="checkout-qa").first()
    if campaign is None:
        campaign = Charity(
            slug="checkout-qa",
            name="Checkout QA",
            page_about="Staging checkout testing. Test payments only.",
            max_number=30,
            max_tickets_per_order=3,
            fixed_price_enabled=True,
            fixed_ticket_price_pence=500,
        )
        db.session.add(campaign)
    campaign.stripe_account_id = connected_id
    db.session.commit()
    if connected_id:
        logging.getLogger("gunicorn.error").info("Staging Checkout QA verified its configured sandbox account")
    else:
        app.logger.warning("Staging Checkout QA could not verify its configured sandbox account")


with app.app_context():
    db.create_all()
    try:
        insp = inspect(db.engine)

        # ---- entry table ----
        entry_cols = {c['name'] for c in insp.get_columns('entry')}
        with db.engine.begin() as conn:
            if 'paid' not in entry_cols:
                conn.execute(text("ALTER TABLE entry ADD COLUMN paid BOOLEAN DEFAULT 0"))
            if 'paid_at' not in entry_cols:
                conn.execute(text("ALTER TABLE entry ADD COLUMN paid_at DATETIME"))
            if 'stripe_account_id' not in entry_cols:
                conn.execute(text("ALTER TABLE entry ADD COLUMN stripe_account_id VARCHAR(64)"))
            if 'earmark_arm' not in entry_cols:
                conn.execute(text("ALTER TABLE entry ADD COLUMN earmark_arm VARCHAR(200)"))
            if 'receipt_url' not in entry_cols:
                conn.execute(text("ALTER TABLE entry ADD COLUMN receipt_url VARCHAR(500)"))

        # ---- charity table ----
        charity_cols = {c['name'] for c in insp.get_columns('charity')}
        with db.engine.begin() as conn:
            if 'stripe_account_id' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN stripe_account_id VARCHAR(64)"))
            if 'tile_about' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN tile_about TEXT"))
            if 'prizes_json' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN prizes_json TEXT"))
            if 'poster_data' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN poster_data TEXT"))
            if 'earmark_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN earmark_enabled BOOLEAN DEFAULT 0"))
            if 'earmark_options_json' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN earmark_options_json TEXT"))
            if 'fixed_price_enabled' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN fixed_price_enabled BOOLEAN DEFAULT 0"))
            if 'fixed_ticket_price_pence' not in charity_cols:
                conn.execute(text("ALTER TABLE charity ADD COLUMN fixed_ticket_price_pence INTEGER DEFAULT 0"))

    except Exception as e:
        print("Auto-migration check failed:", e)

    migrate_campaign_features()

    # Seed default charity for convenience
    if not staging_checkout_qa_enabled() and not Charity.query.filter_by(slug="thekehilla").first():
        db.session.add(Charity(
            slug="thekehilla",
            name="The Kehilla",
            donation_url="https://www.charityextra.com/charity/kehilla",
            max_number=500
        ))
        db.session.commit()
        print("Seeded default charity: /thekehilla")

    seed_staging_campaign_catalogue()
    seed_staging_checkout_qa()

# ====================== PUBLIC PAGES ADDED LATER ======================
@app.route("/charities", methods=["GET"])
def charities():
    try:
        q = Charity.query
        if hasattr(Charity, "name"):
            q = q.order_by(Charity.name.asc())
        rows = q.all()
    except Exception:
        rows = []

    body = """
    <h2>Choose a charity</h2>
    <p class="muted">Pick a Charity raffle page below:</p>
    <div class="stack" style="margin-top:10px;flex-wrap:wrap;">
      {% for c in rows %}
        <a class="pill" href="{{ url_for('charity_page', slug=c.slug) }}">
          <strong>{{ c.name or c.slug or ("Charity #" ~ c.id) }}</strong>
        </a>
      {% else %}
        <p class="muted">No charities found yet.</p>
      {% endfor %}
    </div>
    """
    return render(body, rows=rows, title="Choose a charity")


@app.route("/contact", methods=["GET", "POST"])
def contact():
    return contact_form_page("", "Contact Us")


def contact_form_page(body, title, **context):
    token = session.setdefault("contact_token", uuid4().hex)
    values = {key: "" for key in ("first_name", "last_name", "email", "phone", "message")}
    error = None
    status = 200
    if request.method == "POST":
        if not compare_digest(request.form.get("token", "").encode(), token.encode()):
            abort(400)
        values = {key: request.form.get(key, "").strip() for key in values}
        if request.form.get("website"):
            abort(400)
        email = values["email"]
        limits = {"first_name": 100, "last_name": 100, "email": 254, "message": 4000}
        if any(not values[key] or len(values[key]) > limit for key, limit in limits.items()) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            error, status = "Check your name, email address and message.", 400
        elif len(values["phone"]) > 40 or (values["phone"] and not values["phone"].isprintable()):
            error, status = "Check your phone number or leave it blank.", 400
        elif datetime.utcnow().timestamp() - session.get("contact_sent_at", 0) < 60:
            error, status = "Please wait a minute before sending another message.", 429
        else:
            try:
                send_contact_message(values, token)
            except HTTPError as failure:
                response_type = "JSON" if failure.headers and failure.headers.get_content_type() == "application/json" else "non-JSON"
                app.logger.warning("Contact email provider returned HTTP %s (%s response)", failure.code, response_type)
                error, status = "We couldn’t send your message. Please email us directly.", 503
            except URLError as failure:
                app.logger.warning("Contact email provider connection failed (%s)", type(failure.reason).__name__)
                error, status = "We couldn’t send your message. Please email us directly.", 503
            except (OSError, ValueError) as failure:
                app.logger.warning("Contact email could not be delivered (%s)", type(failure).__name__)
                error, status = "We couldn’t send your message. Please email us directly.", 503
            else:
                session["contact_sent_at"] = datetime.utcnow().timestamp()
                session.pop("contact_token", None)
                flash("Your message has been sent.")
                return redirect(url_for(request.endpoint, _anchor="contact-us"))

    return render(body + """
{% if not archive %}<header class="page-intro"><div class="shell"><h1>Contact <span class="accent">Us</span></h1><p class="lede">Get help with an entry or speak to us about hosting a campaign.</p></div></header>{% endif %}
<section class="contact-block{% if not archive %} standalone-contact{% endif %}" id="contact-us"><div class="shell contact-grid"><div class="stack"><h2>{{ "Contact Us" if archive else "Send a message" }}</h2><p class="lede">Ask us about your entry or tell us about the charity campaign you'd like to run.</p><a href="mailto:{{ contact_email }}">{{ contact_email }}</a></div><form action="{{ url_for(request.endpoint, _anchor='contact-us') }}" method="post" class="panel contact-form">
{% if error %}<p class="notice" role="alert">{{ error }}</p>{% endif %}
      <input type="hidden" name="token" value="{{ token }}">
      <label class="contact-trap" aria-hidden="true">Website<input name="website" tabindex="-1" autocomplete="off"></label>
      <div class="contact-fields">
        <div class="stack">
      <label>First name<input name="first_name" value="{{ values.first_name }}" maxlength="100" autocomplete="given-name" required></label>
      <label>Last name<input name="last_name" value="{{ values.last_name }}" maxlength="100" autocomplete="family-name" required></label>
      <label>Email address<input type="email" name="email" value="{{ values.email }}" maxlength="254" autocomplete="email" required></label>
      <label>Phone number (optional)<input type="tel" name="phone" value="{{ values.phone }}" maxlength="40" autocomplete="tel"></label>
        </div>
      <label class="message">Message<textarea name="message" rows="8" maxlength="4000" required>{{ values.message }}</textarea></label>
      </div>
      <div><button class="btn" type="submit">Send message</button></div>
    </form></div>
    </section>
    """, title=title, token=token, values=values, error=error,
                  archive=request.endpoint != "contact", **context), status


def send_contact_message(values, token):
    phone_line = f"Phone: {values['phone']}\n" if values.get("phone") else ""
    payload = {
        "to": [CONTACT_EMAIL],
        "reply_to": values["email"],
        "subject": "Get My Number website enquiry",
        "text": f"From: {values['first_name']} {values['last_name']} <{values['email']}>\n{phone_line}\n{values['message']}",
    }
    send_site_email(payload, f"contact-{token}")


def send_site_email(payload, idempotency_key):
    api_key = os.environ.get("CONTACT_RESEND_API_KEY")
    sender = os.environ.get("CONTACT_FROM_EMAIL")
    if not api_key or not sender:
        raise ValueError("Website email delivery is not configured")
    payload = {"from": sender, **payload}
    mail_request = Request("https://api.resend.com/emails", data=json.dumps(payload).encode(),
                           headers={"Authorization": f"Bearer {api_key}",
                                    "Content-Type": "application/json",
                                    "Accept": "application/json",
                                    "User-Agent": "GetMyNumber-Contact/1.0",
                                    "Idempotency-Key": idempotency_key})
    with urlopen(mail_request, timeout=8) as response:
        if not json.load(response).get("id"):
            raise ValueError("Contact email provider did not accept the message")


@app.route("/healthz", methods=["GET"])
def healthz():
    try:
        db.session.execute(text("SELECT 1 FROM charity LIMIT 1"))
    except Exception:
        db.session.rollback()
        return ("Database unavailable", 503)
    return ("OK", 200)


@app.route("/how-it-works", methods=["GET", "POST"])
def how_it_works():
    return contact_form_page("""
<header class="page-intro"><div class="shell"><h1>How <span class="accent">It Works</span></h1><p class="lede">Follow the steps from choosing a charity campaign to getting your ticket number and confirmation.</p></div></header>
<section class="shell section how-layout"><div class="stack"><nav class="motion-step-nav" aria-label="Jump to a How It Works step"><a href="#how-step-1" aria-label="Step 1: Enter your details">1</a><a href="#how-step-2" aria-label="Step 2: Answer a question if asked">2</a><a href="#how-step-3" aria-label="Step 3: Review your entry options">3</a><a href="#how-step-4" aria-label="Step 4: Continue to Checkout">4</a><a href="#how-step-5" aria-label="Step 5: Get your number(s)">5</a><a href="#how-step-6" aria-label="Step 6: See your confirmation">6</a></nav><ol class="steps">
<li id="how-step-1" class="motion-step-target" tabindex="-1"><span class="step-no">1</span><div><h3>Enter your details</h3><p>Open the campaign you want to support and enter your name, email address and phone number.</p></div></li>
<li id="how-step-2" class="motion-step-target" tabindex="-1"><span class="step-no">2</span><div><h3>Answer a question if asked</h3><p>Some campaigns ask one or more multiple-choice questions. If you’re asked, answer them correctly to continue.</p></div></li>
<li id="how-step-3" class="motion-step-target" tabindex="-1"><span class="step-no">3</span><div><h3>Review your entry options</h3><p>Before you continue, we’ll show you the total ticket price or the amount that will be temporarily held on your card. Some campaigns also offer free postal entry. You’ll see that option here if it’s available.</p></div></li>
<li id="how-step-4" class="motion-step-target" tabindex="-1"><span class="step-no">4</span><div><h3>Continue to Checkout</h3><p>For fixed-price campaigns, you pay the total for the tickets you’ve selected at GetMyNumber checkout. For variable-price campaigns, GetMyNumber places a temporary hold for the amount shown. If you’ve selected more than one ticket, the hold covers all of them.</p></div></li>
<li id="how-step-5" class="motion-step-target" tabindex="-1"><span class="step-no">5</span><div><h3>Get your number(s)</h3><p>Press <strong>Get My Number</strong> to reveal your randomly assigned number(s). In a match-your-number campaign, number 27 means a £27 donation.</p></div></li>
<li id="how-step-6" class="motion-step-target" tabindex="-1"><span class="step-no">6</span><div><h3>See your confirmation</h3><p>Your confirmation shows your ticket numbers and how much you paid or donated. If a temporary hold was used, GetMyNumber releases the unused amount. Your bank may take time to update the pending amount.</p></div></li>
</ol>
<p class="payment-foot"><span class="payment-lock" aria-hidden="true"></span><span>Stripe securely processes all Card Payments. GetMyNumber does not store card details</span></p>
</div></section>
<script>
(() => {
  const nav = document.querySelector(".motion-step-nav");
  function selectStep(focus) {
    const current = [...nav.querySelectorAll("a")].find(link => link.hash === location.hash);
    for (const link of nav.querySelectorAll("a")) {
      const target = document.getElementById(link.hash.slice(1));
      if (link === current) {
        link.setAttribute("aria-current", "step");
        target.setAttribute("data-active", "");
        if (focus) target.focus({preventScroll: true});
      } else {
        link.removeAttribute("aria-current");
        target.removeAttribute("data-active");
      }
    }
  }
  window.addEventListener("hashchange", () => selectStep(true));
  selectStep(false);
})();
</script>
    """, "How It Works")

@app.route("/faqs", methods=["GET", "POST"])
def faqs():
    body = """
    {% macro question(title) %}
      <details class="faq-item" name="site-faq">
        <summary>{{ title }}</summary>
        <div class="faq-answer">{{ caller() }}</div>
      </details>
    {% endmacro %}

    <header class="page-intro"><div class="shell"><h1>Frequently Asked <span class="accent">Questions</span></h1><p class="lede">Find answers about entering a campaign, checkout, confirmation and hosting.</p></div></header>
    <section class="shell section faq-layout"><div class="ed-faq">
      <section class="faq-group" aria-labelledby="faq-getting-started">
        <h2 id="faq-getting-started">Getting started</h2>
        {% call question('What is GetMyNumber, and how do I enter?') %}
          <p>GetMyNumber helps charities raise funds through prize campaigns. Choose a campaign from
            <a href="{{ url_for('live_campaigns') }}">Live Campaigns</a>, enter your name, email address and phone number, then follow the instructions on the campaign page.</p>
        {% endcall %}
        {% call question('Who can enter?') %}
          <p>You must be 18 or over and live in Great Britain (England, Scotland or Wales).
            Check the <a href="{{ url_for('terms') }}">GetMyNumber Terms</a> and the campaign page for any additional eligibility rules.</p>
        {% endcall %}
        {% call question('Why am I being asked a multiple-choice question?') %}
          <p>Some campaigns include a skill question. Where one is required, you’ll need to answer correctly before continuing.</p>
        {% endcall %}
        {% call question('Can I get more than one ticket or choose my own numbers?') %}
          <p>If the campaign allows multiple tickets, you’ll see a quantity selector on the entry form. Ticket numbers are assigned at random.</p>
        {% endcall %}
        {% call question('Can I enter for free by post?') %}
          <p>If the campaign offers free postal entry, follow the instructions for that campaign. Your entry must arrive before the closing date and time.
            A valid postal entry has the same chance of winning as a paid entry.</p>
        {% endcall %}
      </section>
      <section class="faq-group" aria-labelledby="faq-payments">
        <h2 id="faq-payments">Checkout and payments</h2>
        {% call question('What’s the difference between fixed-price and variable-price campaigns?') %}
          <p>In a fixed-price campaign, each ticket costs the amount shown before checkout, and your numbers appear on the confirmation page.
            Your number does not influence the price you pay.</p>
          <p>In a variable-price campaign, you authorise a temporary card hold and then reveal your number.
            The number that is revealed to you is the price you pay. For example, if you reveal number 27, you pay £27.</p>
          <p>The maximum donation per ticket is the highest ticket number in the campaign. For example, if there are 250 tickets numbered 1 to 250,
            the maximum donation is £250 per ticket.</p>
        {% endcall %}
        {% call question('Why is there a pending amount on my card?') %}
          <p>A pending amount can be the temporary hold you authorised at checkout in a variable-price campaign.
            If the final charge is lower than the hold, the unused amount is released. Your bank may take time to update what you see.</p>
        {% endcall %}
        {% call question('Can I change my donation amount?') %}
          <p>It depends on the campaign. If you can change your donation amount, you’ll see that option before you confirm your entry.</p>
        {% endcall %}
        {% call question('Who handles my card details?') %}
          <p>Stripe securely processes all card payments. GetMyNumber does not store your full card details.</p>
        {% endcall %}
        {% call question('Can I cancel my paid entry?') %}
          <p>Refunds are handled under the campaign’s terms. If you think you were charged incorrectly or charged twice,
            use <a href="{{ url_for('contact') }}">Contact Us</a>.</p>
        {% endcall %}
      </section>
      <section class="faq-group" aria-labelledby="faq-confirmation">
        <h2 id="faq-confirmation">Confirmation and the draw</h2>
        {% call question('How do I know my entry is confirmed, and will I get a receipt?') %}
          <p>The confirmation page shows that your entry is complete and lists your ticket number(s). You may also receive a Stripe payment receipt.
            If you need a copy or can’t find your confirmation, use <a href="{{ url_for('contact') }}">Contact Us</a> with the campaign name and the email address you entered.</p>
        {% endcall %}
        {% call question('What should I do if checkout stops or I’m unsure whether I paid?') %}
          <p>If your bank shows a charge or a pending amount and you haven’t seen a confirmation, use <a href="{{ url_for('contact') }}">Contact Us</a> before trying again.
            Include the campaign name, the email address you entered and the approximate time of checkout.</p>
        {% endcall %}
        {% call question('When is the draw, and how is the winner chosen?') %}
          <p>Check the campaign page for the draw date and any instructions about how to watch or check the result.
            The winner is selected at random from eligible entries received before the closing date and time.</p>
        {% endcall %}
        {% call question('What happens if a campaign is extended or cancelled?') %}
          <p>Check the campaign page for the latest information. If a campaign is cancelled, GetMyNumber will notify entrants through the website or by email.</p>
        {% endcall %}
      </section>
      <section class="faq-group" aria-labelledby="faq-privacy-hosting">
        <h2 id="faq-privacy-hosting">Privacy and hosting</h2>
        {% call question('How is my personal information used?') %}
          <p>We use your details to administer your entry and contact you about the campaign.
            Our <a href="{{ url_for('privacy') }}">Privacy Policy</a> explains what we collect and when we may share it with the campaign organiser or payment provider.</p>
        {% endcall %}
        {% call question('How can my charity host a campaign?') %}
          <p>Use <a href="{{ url_for('contact') }}">Contact Us</a> to tell us about your charity, what you’re raising funds for and when you’d like to run the campaign.
            The GetMyNumber team can talk you through the setup.</p>
        {% endcall %}
      </section>
    </div>
    </section>
    """
    return contact_form_page(body, "Frequently Asked Questions")


@app.errorhandler(404)
def page_not_found(_error):
    return render("""
    <div class="hero">
      <h1>Page not found</h1>
      <p class="muted">Check the address or return to the homepage.</p>
      <a class="btn" href="{{ url_for('home') }}">Back to home</a>
    </div>
    """, title="Page not found"), 404


@app.route("/admin", methods=["GET"])
def admin_root():
    # Send anyone hitting /admin to the real dashboard
    return redirect("/admin/charities")

# ====== LOCAL RUNNER ==========================================================

if __name__ == "__main__":
    app.run(debug=False)
