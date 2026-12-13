"""Firebase sign-in tests. Run with:  python manage.py test forensics
The Google token check is replaced by a fake, so nothing here reaches Firebase or Google."""
import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest import mock

from django.test import Client, TestCase

import config
from src import evidence, validate

from . import firebase_auth

PROJECT = "arixa-test"
FIREBASE_ENV = {
    "FIREBASE_API_KEY": "test-web-key", "FIREBASE_AUTH_DOMAIN": f"{PROJECT}.firebaseapp.com",
    "FIREBASE_PROJECT_ID": PROJECT, "FIREBASE_APP_ID": "1:123:web:abc",
    "FIREBASE_ALLOWED_EMAILS": "lead@example.com,@team.example.org",
    "ARIXA_DEMO_LOGIN": "on",
}


def claims(email="lead@example.com", verified=True, project=PROJECT, provider="google.com"):
    return {"iss": f"https://securetoken.google.com/{project}", "aud": project, "sub": "uid-123",
            "email": email, "email_verified": verified, "name": "Lead Analyst",
            "firebase": {"sign_in_provider": provider}}


class FirebaseLoginTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
        validate._point_config_at(self.tmp / "case")          # custody log goes to a temp case
        self.env = mock.patch.dict(os.environ, FIREBASE_ENV)
        self.env.start()
        self.envfile = mock.patch.object(firebase_auth, "_env_file", return_value={})
        self.envfile.start()                                   # ignore the developer's real src/.env
        self.client = Client(enforce_csrf_checks=True)

    def tearDown(self):
        self.envfile.stop()
        self.env.stop()
        for name, value in self.saved.items():
            setattr(config, name, value)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _post(self, token="tok", next_url="/start/", fake=None):
        page = self.client.get("/login/")
        csrf = page.cookies["csrftoken"].value
        with mock.patch.object(firebase_auth, "_verify_token", return_value=fake if fake is not None else claims()) as v:
            res = self.client.post("/auth/firebase/", data=json.dumps({"idToken": token, "next": next_url}),
                                   content_type="application/json", HTTP_X_CSRFTOKEN=csrf)
        return res, v

    def test_login_page_shows_firebase_only_when_configured(self):
        html = self.client.get("/login/").content.decode()
        self.assertIn("Sign in with Google", html)
        self.assertIn(f"firebasejs/{firebase_auth.SDK_VERSION}/firebase-auth.js", html)
        with mock.patch.dict(os.environ, {"FIREBASE_APP_ID": ""}):
            self.assertNotIn("Sign in with Google", Client().get("/login/").content.decode())

    def test_allowed_verified_user_gets_a_session_and_a_custody_entry(self):
        res, verify = self._post(token="SECRET-ID-TOKEN")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(res.json()["next"], "/start/")
        verify.assert_called_once_with("SECRET-ID-TOKEN", PROJECT)
        self.assertEqual(self.client.session["analyst_username"], "lead@example.com")
        self.assertEqual(self.client.session["auth_method"], "firebase")
        self.assertEqual(self.client.get("/start/").status_code, 200)
        log = "\n".join(evidence.read_custody_log())
        self.assertIn("ANALYST_AUTHENTICATED", log)
        self.assertIn('"method": "firebase"', log)
        self.assertNotIn("SECRET-ID-TOKEN", log)               # the ID token itself is never logged

    def test_domain_rule_allows_a_whole_domain(self):
        res, _ = self._post(fake=claims(email="Someone@Team.Example.org"))
        self.assertEqual(res.status_code, 200, res.content)

    def test_email_not_on_the_allow_list_is_refused(self):
        res, _ = self._post(fake=claims(email="stranger@example.net"))
        self.assertEqual(res.status_code, 403)
        self.assertNotIn("analyst_logged_in", self.client.session)
        self.assertIn("ANALYST_LOGIN_REFUSED", "\n".join(evidence.read_custody_log()))

    def test_lookalike_domain_is_refused(self):
        res, _ = self._post(fake=claims(email="x@evilteam.example.org"))
        self.assertEqual(res.status_code, 403)

    def test_empty_allow_list_refuses_everyone(self):
        with mock.patch.dict(os.environ, {"FIREBASE_ALLOWED_EMAILS": ""}):
            res, _ = self._post()
        self.assertEqual(res.status_code, 403)

    def test_unverified_email_is_refused(self):
        res, _ = self._post(fake=claims(verified=False, provider="password"))
        self.assertEqual(res.status_code, 403)
        self.assertIn("verify your email", res.json()["error"])

    def test_token_from_another_project_is_refused(self):
        res, _ = self._post(fake=claims(project="someone-elses-app"))
        self.assertEqual(res.status_code, 403)

    def test_a_token_google_rejects_is_refused(self):
        page = self.client.get("/login/")
        with mock.patch.object(firebase_auth, "_verify_token", side_effect=ValueError("bad signature")):
            res = self.client.post("/auth/firebase/", data=json.dumps({"idToken": "forged"}),
                                   content_type="application/json",
                                   HTTP_X_CSRFTOKEN=page.cookies["csrftoken"].value)
        self.assertEqual(res.status_code, 403)
        self.assertNotIn("bad signature", res.json()["error"])

    def test_csrf_is_required(self):
        with mock.patch.object(firebase_auth, "_verify_token", return_value=claims()):
            res = self.client.post("/auth/firebase/", data=json.dumps({"idToken": "tok"}),
                                   content_type="application/json")
        self.assertEqual(res.status_code, 403)
        self.assertNotIn("analyst_logged_in", self.client.session)

    def test_next_cannot_redirect_off_site(self):
        res, _ = self._post(next_url="https://evil.example/phish")
        self.assertEqual(res.json()["next"], "/start/")

    def test_demo_login_can_be_switched_off(self):
        with mock.patch.dict(os.environ, {"ARIXA_DEMO_LOGIN": "off"}):
            client = Client()
            html = client.get("/login/").content.decode()
            self.assertNotIn('id="login-form"', html)
            self.assertNotIn("SecOps Admin", html)
            client.post("/login/", {"username": "admin", "password": "admin"})
            self.assertNotIn("analyst_logged_in", client.session)

    def test_not_configured_server_refuses_firebase_tokens(self):
        with mock.patch.dict(os.environ, {"FIREBASE_PROJECT_ID": ""}):
            res, verify = self._post()
        self.assertEqual(res.status_code, 403)
        verify.assert_not_called()

    def test_open_registration_lets_any_verified_account_in(self):
        with mock.patch.dict(os.environ, {"FIREBASE_ALLOWED_EMAILS": "*"}):
            self.assertIn("create an account", self.client.get("/login/").content.decode())
            res, _ = self._post(fake=claims(email="newcomer@anywhere.example", provider="password"))
        self.assertEqual(res.status_code, 200, res.content)
        log = "\n".join(evidence.read_custody_log())
        self.assertIn("ANALYST_REGISTERED", log)
        self.assertIn("newcomer@anywhere.example", log)

    def test_open_registration_still_requires_a_verified_email(self):
        with mock.patch.dict(os.environ, {"FIREBASE_ALLOWED_EMAILS": "*"}):
            res, _ = self._post(fake=claims(email="newcomer@anywhere.example", verified=False))
        self.assertEqual(res.status_code, 403)

    def test_registration_is_logged_only_on_the_first_sign_in(self):
        self._post()
        self.client.get("/logout/")
        self._post()
        self.assertEqual("\n".join(evidence.read_custody_log()).count("ANALYST_REGISTERED"), 1)


class AiSwitchTests(TestCase):
    """The Local / Cloud AI switch and the local model controls. Docker and Ollama are faked."""

    def setUp(self):
        from django.contrib.auth.models import User
        from src import ai_helper, local_ai
        self.ai_helper, self.local_ai = ai_helper, local_ai
        self.tmp = Path(tempfile.mkdtemp())
        self.saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
        validate._point_config_at(self.tmp / "case")
        self.patches = [
            mock.patch.object(ai_helper, "_read_env_file", return_value={}),
            mock.patch.object(local_ai, "status", return_value={
                "running": False, "model": "qwen2.5:7b", "model_ready": False,
                "loaded": False, "gpu": None, "error": None}),
            mock.patch.dict(os.environ, {"AI_MODE": ""}),
        ]
        for p in self.patches:
            p.start()
        self.client = Client()
        self.client.force_login(User.objects.create_user("lead"))

    def tearDown(self):
        for p in self.patches:
            p.stop()
        for name, value in self.saved.items():
            setattr(config, name, value)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _mode(self, mode, client=None):
        return (client or self.client).post("/api/ai/mode/", data=json.dumps({"mode": mode}),
                                            content_type="application/json")

    def test_switch_to_local_and_back(self):
        self.assertEqual(self.client.get("/api/ai/state/").json()["mode"], "cloud")
        res = self._mode("local")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["mode"], "local")
        self.assertEqual(self.ai_helper.get_mode(), "local")
        self.assertEqual(self._mode("cloud").json()["mode"], "cloud")
        log = "\n".join(evidence.read_custody_log())
        self.assertEqual(log.count("AI_MODE_CHANGED"), 2)

    def test_bad_mode_is_refused(self):
        self.assertEqual(self._mode("everywhere").status_code, 400)
        self.assertEqual(self.ai_helper.get_mode(), "cloud")

    def test_switch_needs_a_signed_in_analyst(self):
        self.assertEqual(self._mode("local", client=Client()).status_code, 401)
        self.assertEqual(Client().get("/api/ai/state/").status_code, 401)

    def test_local_model_can_only_be_started_from_this_computer(self):
        with mock.patch.object(self.local_ai, "can_control", return_value=True), \
                mock.patch("forensics.views.labctl.docker_path", return_value="docker"), \
                mock.patch.object(self.local_ai, "start_job") as start:
            res = self.client.post("/api/ai/local/start/", REMOTE_ADDR="10.0.0.5")
            self.assertEqual(res.status_code, 403)
            start.assert_not_called()
            res = self.client.post("/api/ai/local/start/", REMOTE_ADDR="127.0.0.1")
            self.assertEqual(res.status_code, 200)
            start.assert_called_once_with("start")

    def test_local_model_controls_are_off_where_the_lab_is_off(self):
        with mock.patch.object(self.local_ai, "can_control", return_value=False), \
                mock.patch.object(self.local_ai, "start_job") as start:
            res = self.client.post("/api/ai/local/start/", REMOTE_ADDR="127.0.0.1")
        self.assertEqual(res.status_code, 403)
        start.assert_not_called()

    def test_state_reports_both_sides(self):
        st = self.client.get("/api/ai/state/").json()
        self.assertEqual(st["local"]["model"], "qwen2.5:7b")
        self.assertFalse(st["local"]["ready"])
        self.assertIn("not running", st["local"]["message"])
        self.assertIn("ready", st["cloud"])


class GoLiveTests(TestCase):
    """"Go live" lands on the dashboard even when nothing has streamed in yet."""

    def setUp(self):
        from django.contrib.auth.models import User
        self.tmp = Path(tempfile.mkdtemp())
        self.saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
        validate._point_config_at(self.tmp / "case")          # an empty case
        self.client = Client()
        self.client.force_login(User.objects.create_user("lead"))

    def tearDown(self):
        for name, value in self.saved.items():
            setattr(config, name, value)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_go_live_opens_the_dashboard_on_an_empty_case(self):
        page = self.client.get("/?live=1").content.decode()
        self.assertIn('id="tab-overview"', page)
        self.assertIn('id="live-waiting"', page)
        self.assertNotIn('class="hero-page-wrapper"', page)

    def test_plain_dashboard_on_an_empty_case_still_offers_upload(self):
        page = self.client.get("/").content.decode()
        self.assertIn('class="hero-page-wrapper"', page)
        self.assertNotIn('id="tab-overview"', page)

    def test_start_page_go_live_link(self):
        self.assertIn('href="/?live=1"', self.client.get("/start/").content.decode())


class TimelinePagingTests(TestCase):
    """The Timeline tab asks for one page of events at a time instead of the whole case."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from src import pipeline
        cls.tmp = Path(tempfile.mkdtemp())
        cls.saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
        validate._point_config_at(cls.tmp / "case")
        pipeline.ingest([config.SAMPLE_LOGS_DIR / "scenario1_ssh_bruteforce"], verbose=False)

    @classmethod
    def tearDownClass(cls):
        for name, value in cls.saved.items():
            setattr(config, name, value)
        validate._remove(cls.tmp)
        super().tearDownClass()

    def setUp(self):
        from django.contrib.auth.models import User
        self.client = Client()
        self.client.force_login(User.objects.create_user("lead"))

    def get(self, query=""):
        return self.client.get(f"/api/events/?{query}").json()

    def test_without_limit_every_event_comes_back_as_before(self):
        everything = self.get()
        self.assertGreater(everything["count"], 20)
        self.assertEqual(len(everything["events"]), everything["count"])

    def test_pages_join_up_into_the_full_ordered_list(self):
        everything = [e["id"] for e in self.get()["events"]]
        ids, offset = [], 0
        while True:
            page = self.get(f"limit=7&offset={offset}")
            self.assertEqual(page["offset"], offset)
            self.assertEqual(page["count"], len(everything))     # count is for the whole set
            if not page["events"]:
                break
            ids += [e["id"] for e in page["events"]]
            offset += len(page["events"])
        self.assertEqual(ids, everything)

    def test_anchor_end_returns_the_newest_events(self):
        everything = self.get()["events"]
        page = self.get("limit=5&anchor=end")
        self.assertEqual([e["id"] for e in page["events"]], [e["id"] for e in everything[-5:]])
        self.assertEqual(page["offset"], len(everything) - 5)

    def test_filters_and_page_rows_keep_their_details(self):
        whole = self.get("sev=CRITICAL,HIGH")
        page = self.get("sev=CRITICAL,HIGH&limit=2")
        self.assertEqual(page["count"], whole["count"])
        self.assertEqual(page["buckets"], whole["buckets"])        # chart covers every match
        self.assertTrue(all(e["severity"] in ("CRITICAL", "HIGH") for e in page["events"]))
        self.assertIn("raw_time", page["events"][0])                # location details still added

    def test_bad_paging_values_are_clamped(self):
        page = self.get("limit=999999&offset=-4")
        self.assertEqual(page["offset"], 0)
        self.assertLessEqual(len(page["events"]), 1000)
        self.assertEqual(self.get("limit=abc&offset=xyz")["offset"], 0)

    def test_attack_overview_and_clicking_a_technique(self):
        data = self.client.get("/api/attack-overview/").json()
        self.assertEqual(len(data["matrix"]), 10)
        brute = next(t for c in data["matrix"] for t in c["techniques"] if t["id"] == "T1110")
        self.assertTrue(brute["fired"])
        self.assertTrue(data["path"]["incidents"])
        # the Timeline shows exactly the events of the clicked technique
        ids = ",".join(map(str, brute["detection_ids"]))
        page = self.get(f"det={ids}&limit=200")
        self.assertEqual(page["count"], brute["events"])
        self.assertLess(page["count"], page["total"])

    def test_an_unknown_detection_shows_no_events_not_all(self):
        self.assertEqual(self.get("det=999999&limit=5")["count"], 0)

    def test_alerts_api_never_shows_the_webhook_address(self):
        hook = "https://hooks.slack.com/services/T0/B0/topsecret999"
        with mock.patch.dict(os.environ, {"ARIXA_ALERT_WEBHOOK": hook}):
            res = self.client.get("/api/alerts/")
        self.assertEqual(res.json()["settings"]["kind"], "slack")
        self.assertNotIn("topsecret999", res.content.decode())
        self.assertTrue(res.json()["alerts"])

    def test_test_alert_needs_post_and_a_csrf_token(self):
        from django.contrib.auth.models import User
        from src import alerts
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(User.objects.get(username="lead"))
        self.assertEqual(strict.get("/api/alerts/test/").status_code, 405)
        self.assertEqual(strict.post("/api/alerts/test/").status_code, 403)          # no CSRF token
        page = strict.get("/")
        token = page.cookies["csrftoken"].value
        with mock.patch.object(alerts, "_post") as post, \
                mock.patch.dict(os.environ, {"ARIXA_ALERT_WEBHOOK": "https://discord.com/api/webhooks/1/x"}):
            res = strict.post("/api/alerts/test/", HTTP_X_CSRFTOKEN=token)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["kind"], "discord")
        self.assertEqual(post.call_count, 1)
