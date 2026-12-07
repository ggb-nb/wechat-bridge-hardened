"""Tests for our own hardened modules only. No upstream code is run.

Run from the hardened dir:
    python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import access_control as ac
import features


class TestRoles(unittest.TestCase):
    def test_unknown_is_other(self):
        self.assertEqual(ac.classify_sender("", "owner1"), "other")
        self.assertEqual(ac.classify_sender("x", "owner1"), "other")
        self.assertEqual(ac.classify_sender("owner1", "owner1"), "owner")

    def test_privileged_denied_for_other(self):
        reply, needs = ac.handle_for_role("学习通进度", "other")
        self.assertEqual(reply, ac.REFUSAL)
        self.assertTrue(needs)

    def test_natural_language_privacy_blocked(self):
        reply, needs = ac.handle_for_role("他电话多少", "other")
        self.assertEqual(reply, ac.REFUSAL)

    def test_subscribe_is_privileged(self):
        self.assertIn("订阅", ac.PRIVILEGED_COMMANDS)
        self.assertIn("安装更新", ac.PRIVILEGED_COMMANDS)

    def test_digest_default_is_other(self):
        self.assertEqual(features.build_digest({"学习": "x"}), "")

    def test_humanize_never_drops_content(self):
        out = features.humanize_reply("第一段。\n第二段。\n第三段。\n第四段。")
        self.assertEqual("".join(out).count("段"), 4)
        # D-03: an empty reply returns [] (send nothing), not a fake
        # "收到" acknowledgement. The caller must log the failure.
        self.assertEqual(features.humanize_reply(""), [])
        self.assertEqual(features.humanize_reply("   "), [])

    def test_approval_persists(self):
        with tempfile.TemporaryDirectory() as d:
            r1 = ac.record_approval(d, "sister", "学习通进度")
            r2 = ac.record_approval(d, "sister", "学习通进度")
            self.assertEqual(r1.request_id, r2.request_id)  # deduped
            self.assertTrue(ac.decide_approval(d, r1.request_id, True))

    def test_redact_spaced_phone(self):
        self.assertNotIn("138", ac.redact_for_non_owner("电话 138 1234 5678"))


class TestB7Fixes(unittest.TestCase):
    """Tests for the B-group 7th-section fixes (2026-12-07)."""

    def test_bare_yes_not_privileged_but_question_blocked(self):
        # B7-05: "好" is ordinary chat; "他电话多少" is still blocked.
        reply, needs = ac.handle_for_role("好", "other")
        self.assertIsNone(reply)
        self.assertFalse(needs)
        reply, needs = ac.handle_for_role("他电话多少", "other")
        self.assertEqual(reply, ac.REFUSAL)

    def test_keyword_statement_not_blocked(self):
        # B7-05: statements that merely mention a keyword are chat.
        self.assertIsNone(ac.handle_for_role("这张照片真好看", "other")[0])
        self.assertIsNone(ac.handle_for_role("文件发你了", "other")[0])
        reply, _ = ac.handle_for_role("几点上课", "other")
        self.assertEqual(reply, ac.REFUSAL)  # "几点" is a question signal

    def test_humanize_keeps_long_reply_mentioning_ai(self):
        # B7-06: a long reply that mentions AI must not be replaced.
        out = features.humanize_reply("你是不是AI做的PPT？这个PPT有十页，内容是职业规划。")
        self.assertIn("十页", "".join(out))

    def test_humanize_short_identity_question(self):
        self.assertEqual(features.humanize_reply("你是不是AI？"),
                         [features.IDENTITY_ANSWER])

    def test_digest_queue_consume_clears(self):
        # B7-07: consume empties the queue so the next digest is fresh.
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "digest_queue.json")
            real_dnd = features.is_dnd_now
            features.is_dnd_now = lambda now=None: True  # pretend it is night
            try:
                self.assertTrue(features.queue_for_digest("夜里消息", q, "o1"))
            finally:
                features.is_dnd_now = real_dnd
            got = features.consume_digest_queue(q)
            self.assertEqual(len(got), 1)
            self.assertEqual(features.consume_digest_queue(q), [])

    def test_confirm_binding_dedup_and_empty(self):
        # B7-08: empty number rejected; same number confirmed once.
        # A group (E-18 first half): the number must be issued first
        # via record_pending_binding; an unissued number confirms nothing.
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(ac.confirm_binding(d, "", "o1"))
            self.assertFalse(ac.confirm_binding(d, "B-1", "o1"))
            self.assertTrue(ac.record_pending_binding(d, "B-1", "o1"))
            self.assertTrue(ac.confirm_binding(d, "B-1", "o1"))
            self.assertTrue(ac.confirm_binding(d, "B-1", "o1"))
            import json as _j
            # X-04: single-file atomic confirmation -- the record lives
            # in pending_bindings.json (status confirmed); no second
            # binding_confirmations.json is written any more.
            self.assertFalse(os.path.exists(os.path.join(d, "binding_confirmations.json")))
            recs = _j.loads(open(os.path.join(d, "pending_bindings.json"),
                                 encoding="utf-8").read())
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["status"], "confirmed")

    def test_decide_approval_corrupt_file(self):
        # B7-09: corrupt approval file returns False, does not raise.
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "approval_requests.json"), "w").write("{broken")
            self.assertFalse(ac.decide_approval(d, "APR-1-x", True))

    def test_approval_id_random(self):
        # X-02 supersedes B7-09: ids must NOT be predictable from
        # sender+command+timestamp (old deterministic sha256 was
        # computable offline). Same inputs now give different ids.
        r1 = ac.ApprovalRequest("s", "cmd", asked_at=1700000000)
        r2 = ac.ApprovalRequest("s", "cmd", asked_at=1700000000)
        self.assertNotEqual(r1.request_id, r2.request_id)
        self.assertTrue(r1.request_id.startswith("APR-"))

    def test_rate_limiter_malformed_keys(self):
        # B7-10: malformed keys / colon sender ids must not crash allow().
        with tempfile.TemporaryDirectory() as d:
            import json as _j
            with open(os.path.join(d, "rate_limit.json"), "w") as f:
                _j.dump({"garbage-no-colon": 5, "a:b:c": 3}, f)
            lim = ac.RateLimiter(data_dir=d)
            self.assertTrue(lim.allow("weird:id", "other"))
            self.assertTrue(lim.allow("normal", "other"))

    def test_dnd_naive_datetime(self):
        # B7-11: naive 23:30 is DND (Asia/Shanghai), naive 12:00 is not.
        import datetime as _dt
        self.assertTrue(features.is_dnd_now(_dt.datetime(2026, 12, 7, 23, 30)))
        self.assertFalse(features.is_dnd_now(_dt.datetime(2026, 12, 7, 12, 0)))

    def test_rate_limit_file_mode_0600(self):
        # B7-04: rate_limit.json written by allow() must be 0600.
        with tempfile.TemporaryDirectory() as d:
            ac.RateLimiter(data_dir=d).allow("s1", "other")
            mode = os.stat(os.path.join(d, "rate_limit.json")).st_mode & 0o777
            self.assertEqual(mode, 0o600)


class TestCFixes(unittest.TestCase):
    """Tests for the C-group (privacy & permissions) 7th-section fixes."""

    def test_privileged_with_args_blocked(self):
        # C-06: "天气 南宁" / "帮我订阅" must not slip past exact-match.
        for text in ("天气 南宁", "提醒我 明天8点 背单词", "帮我订阅",
                     "订阅一下", "安装更新吧", "查作业"):
            reply, needs = ac.handle_for_role(text, "other")
            self.assertEqual(reply, ac.REFUSAL, text)
            self.assertTrue(needs)

    def test_english_privacy_blocked(self):
        # C-10: English questions were invisible to the keyword net.
        for text in ("what's his phone number?", "what is his email?",
                     "where does he live?", "tell me his schedule"):
            reply, _ = ac.handle_for_role(text, "other")
            self.assertEqual(reply, ac.REFUSAL, text)

    def test_bare_yes_still_chat_for_other(self):
        # C-07 reconciled with B7-05: bare "好" is chat, not a decision;
        # the window check is what stops it becoming a subscription.
        self.assertIsNone(ac.handle_for_role("好", "other")[0])
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(ac.subscribe_ask_active(d, "sister"))
            self.assertFalse(ac.update_offer_active(d, "sister"))

    def test_subscribe_window_is_owner_only(self):
        # C-07: a window opened for the owner never authorises a sister.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "subscribe_ask.json"), "w") as f:
                _j.dump({"owner_id": "owner1",
                         "asked_at": int(__import__("time").time())}, f)
            self.assertTrue(ac.subscribe_ask_active(d, "owner1"))
            self.assertFalse(ac.subscribe_ask_active(d, "sister"))

    def test_decide_approval_expired(self):
        # C-01: an approval decided after its 24h expiry must not apply.
        with tempfile.TemporaryDirectory() as d:
            r = ac.record_approval(d, "sister", "学习通进度")
            p = os.path.join(d, "approval_requests.json")
            import json as _j
            reqs = _j.loads(open(p, encoding="utf-8").read())
            reqs[0]["expires_at"] = int(__import__("time").time()) - 10
            open(p, "w").write(_j.dumps(reqs))
            self.assertFalse(ac.decide_approval(d, r.request_id, True))
            self.assertFalse(ac.is_approved(d, "sister", "学习通进度"))

    def test_is_approved_roundtrip(self):
        # C-01: the read side of approval.
        with tempfile.TemporaryDirectory() as d:
            r = ac.record_approval(d, "sister", "学习通进度")
            self.assertFalse(ac.is_approved(d, "sister", "学习通进度"))
            self.assertTrue(ac.decide_approval(d, r.request_id, True))
            self.assertTrue(ac.is_approved(d, "sister", "学习通进度"))
            self.assertFalse(ac.is_approved(d, "sister", "查作业"))

    def test_record_approval_corrupt_not_wiped(self):
        # C-03: a corrupt file must raise, not silently erase the queue.
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "approval_requests.json"), "w").write("{broken")
            with self.assertRaises(RuntimeError):
                ac.record_approval(d, "sister", "学习通进度")

    def test_load_primary_owner_id_ambiguous(self):
        # C-11: two distinct ids in owner.json => fail closed ("").
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "owner.json"), "w") as f:
                _j.dump({"owner_id": "owner1",
                         "owner_ids": ["owner1", "sister"]}, f)
            self.assertEqual(ac.load_primary_owner_id(d), "")
            with open(os.path.join(d, "owner.json"), "w") as f:
                _j.dump({"owner_id": "owner1", "owner_ids": ["owner1"]}, f)
            self.assertEqual(ac.load_primary_owner_id(d), "owner1")

    def test_revoke_sender(self):
        # C-16: removal revokes subscription, token, approvals, digest.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "version_notify.json"), "w") as f:
                _j.dump({"subscribed": ["owner1", "sister"],
                         "notified": {"sister": "v1.3.2"}}, f)
            with open(os.path.join(d, "contacts.json"), "w") as f:
                _j.dump({"sister": {"context_token": "tok",
                                    "updated_at": 1}}, f)
            r = ac.record_approval(d, "sister", "学习通进度")
            ac.decide_approval(d, r.request_id, True)
            rep = ac.revoke_sender(d, "sister")
            self.assertEqual(rep["unsubscribed"], 1)
            self.assertTrue(rep["contact_token_removed"])
            self.assertEqual(rep["approvals_revoked"], 1)
            self.assertFalse(ac.is_approved(d, "sister", "学习通进度"))

    def test_require_push_to_owner_raises(self):
        # C-18: a wrong proactive recipient raises instead of a
        # bool a caller might ignore.
        with self.assertRaises(ValueError):
            ac.require_push_to_owner("sister", "owner1", "proactive-image")
        ac.require_push_to_owner("owner1", "owner1")

    def test_redact_landline_and_wxid(self):
        # C-15: landline and WeChat IDs were not redacted.
        self.assertNotIn("010-12345678",
                         ac.redact_for_non_owner("座机 010-12345678"))
        self.assertNotIn("wxid_ab12",
                         ac.redact_for_non_owner("微信 wxid_ab12"))
        self.assertEqual(ac.reply_to_non_owner("电话 13812345678"),
                         "电话 [电话已隐藏]")

    def test_rate_limiter_corrupt_denies(self):
        # C-13: a corrupt limit file denies (fail closed), not resets.
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "rate_limit.json"), "w").write("{broken")
            self.assertFalse(ac.RateLimiter(data_dir=d).allow("s1", "other"))

    def test_quick_command_with_args(self):
        # C-06 (features side): "天气 南宁" dispatches, non-owner refused.
        self.assertEqual(features.handle_quick_command("天气 南宁", sender_role="other"),
                         ac.REFUSAL)
        self.assertIn("还没接通",
                      features.handle_quick_command("天气 南宁", sender_role="owner"))

    def test_todo_stale_date_refused(self):
        # C-09: a todo file without today's date is not returned.
        import datetime as _dt
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8") as f:
                f.write("2026年11月01日\n背单词\n")
            out = features.handle_quick_command("今日待办", data_dir=d, sender_role="owner")
            self.assertIn("不是今天的", out)
            today = _dt.datetime.now(features.TZ).strftime("%m月%d日")
            with open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8") as f:
                f.write(f"{today}\n背单词\n")
            self.assertIn("背单词",
                          features.handle_quick_command("今日待办", data_dir=d, sender_role="owner"))

    def test_drain_digest_queue_filters(self):
        # C-08: only the owner's fresh items come out of the queue.
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "digest_queue.json")
            real_dnd = features.is_dnd_now
            features.is_dnd_now = lambda now=None: True
            try:
                self.assertTrue(features.queue_for_digest("主人夜里消息", q, "o1"))
                self.assertFalse(features.queue_for_digest("姐姐夜里消息", q, "sis", role="other"))
            finally:
                features.is_dnd_now = real_dnd
            self.assertEqual(features.drain_digest_queue(q, "o1"), ["主人夜里消息"])
            self.assertEqual(features.drain_digest_queue(q, "o1"), [])

    def test_is_binding_confirmed_query(self):
        # C-12: the read side of binding confirmation.
        # A group (E-18 first half): issuance must be recorded first.
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(ac.is_binding_confirmed(d, "B-1", "o1"))
            ac.record_pending_binding(d, "B-1", "o1")
            ac.confirm_binding(d, "B-1", "o1")
            self.assertTrue(ac.is_binding_confirmed(d, "B-1", "o1"))
            self.assertFalse(ac.is_binding_confirmed(d, "B-1", "sister"))


class TestEMaintainability(unittest.TestCase):
    """E-group (maintainability & upgrade) tests, 2026-12-07.

    The patch scripts are the highest-risk code in the fork
    (fail-closed, backup, version bump) and had zero tests (E-24).
    Fixtures are SYNTHETIC: they are built from the patch anchors
    in apply_hardening.PATCHES themselves, not from upstream code.
    """

    def _fake_ilink(self, missing=None, duplicate=None):
        import apply_hardening as ah
        parts = ['VERSION = "1.3.2"', "import random", ""]
        for name, old, _new in ah.PATCHES:
            if name == missing:
                continue
            parts.append(old)
            if name == duplicate:
                parts.append(old)
        for _name, old, _new in ah.PATCHES_ALL:
            parts.append("x = " + old)
        return "\n".join(parts) + "\n"

    def _run_script(self, module_name, target):
        import contextlib
        import io
        mod = __import__(module_name)
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", [module_name, str(target)]):
            with contextlib.redirect_stdout(buf):
                rc = mod.main()
        return rc, buf.getvalue()

    def test_apply_success_writes_backup_and_version(self):
        # E-01/E-03/E-07/E-09: success bumps version, keeps a backup,
        # records the patch set, and preserves the file mode (B7-02).
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "ilink.py")
            original = self._fake_ilink()
            with open(fake, "w", encoding="utf-8") as f:
                f.write(original)
            os.chmod(fake, 0o755)
            rc, out = self._run_script("apply_hardening", fake)
            self.assertEqual(rc, 0, out)
            self.assertIn("PV-version-bump", out)
            written = __import__("pathlib").Path(fake).read_text(encoding="utf-8")
            self.assertIn('VERSION = "1.3.2.1"', written)  # F1-01, was 1.3.3
            self.assertIn('HARDENED_BUILD = "hardened"', written)
            self.assertIn('HARDENED_PATCHES = "P1-P22"', written)
            self.assertIn("secrets.randbits(32)", written)
            self.assertIn("BIND_DEFAULT_SECONDS = 300", written)
            self.assertEqual(os.stat(fake).st_mode & 0o777, 0o755)
            bak = os.path.join(d, "ilink.py.bak-hardened")
            self.assertTrue(os.path.exists(bak))
            self.assertEqual(__import__("pathlib").Path(bak).read_text(encoding="utf-8"), original)
            # Second run refuses: the file is already hardened.
            rc2, _ = self._run_script("apply_hardening", fake)
            self.assertEqual(rc2, 1)

    def test_apply_failure_leaves_no_backup_and_no_write(self):
        # E-03: a failed run must have NO side effects at all.
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "ilink.py")
            original = self._fake_ilink(missing="P4-bind-5min")
            with open(fake, "w", encoding="utf-8") as f:
                f.write(original)
            rc, out = self._run_script("apply_hardening", fake)
            self.assertEqual(rc, 1, out)
            self.assertIn("SKIPPED: P4-bind-5min", out)
            self.assertEqual(__import__("pathlib").Path(fake).read_text(encoding="utf-8"), original)
            self.assertFalse(os.path.exists(os.path.join(d, "ilink.py.bak-hardened")))

    def test_apply_duplicate_anchor_fails(self):
        # E-01: a pattern occurring twice must fail, not patch one copy.
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "ilink.py")
            original = self._fake_ilink(duplicate="P11-seen-cap")
            with open(fake, "w", encoding="utf-8") as f:
                f.write(original)
            rc, out = self._run_script("apply_hardening", fake)
            self.assertEqual(rc, 1, out)
            self.assertIn("occurs 2 times", out)
            self.assertEqual(__import__("pathlib").Path(fake).read_text(encoding="utf-8"), original)

    def test_hook_success_and_failure(self):
        # E-02/E-04/E-07: success patches + backs up; failure leaves
        # no backup, so a retry is not blocked (the old order left a
        # backup behind and the next run refused to proceed).
        good = ('#!/bin/sh\n'
                'echo "[$(now)] $(printf \'%s\' "${out}" | head -c 200)" >> "$POLLLOG"\n')
        with tempfile.TemporaryDirectory() as d:
            sh = os.path.join(d, "ilink-watch.sh")
            with open(sh, "w", encoding="utf-8") as f:
                f.write(good)
            os.chmod(sh, 0o755)
            rc, out = self._run_script("hook_hardening", sh)
            self.assertEqual(rc, 0, out)
            written = __import__("pathlib").Path(sh).read_text(encoding="utf-8")
            self.assertIn("POLL_ERROR: poll failed (output redacted, see stderr)", written)
            self.assertIn("# HARDENED: do not set ILINK_CLIENT", written)
            self.assertEqual(os.stat(sh).st_mode & 0o777, 0o755)
            self.assertTrue(os.path.exists(os.path.join(d, "ilink-watch.sh.bak-hardened")))
            # Failure: no H1 line -> rc 1, original untouched, no backup.
            bad = os.path.join(d, "other.sh")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho hi\n")
            rc, out = self._run_script("hook_hardening", bad)
            self.assertEqual(rc, 1, out)
            self.assertEqual(__import__("pathlib").Path(bad).read_text(encoding="utf-8"), "#!/bin/sh\necho hi\n")
            self.assertFalse(os.path.exists(os.path.join(d, "other.sh.bak-hardened")))
            # Already-hardened hook script refuses.
            rc, _ = self._run_script("hook_hardening", sh)
            self.assertEqual(rc, 1)

    @unittest.skipUnless(__import__("importlib").util.find_spec("cryptography"),
                         "cryptography not installed here; session_crypto untestable")
    def test_session_crypto_roundtrip_and_migrate(self):
        # E-11/E-12: encrypt -> load round-trips at 0600; migrate
        # deletes the plaintext; the permission check flags stray
        # *.tmp files and unlisted *.json files.
        import json as _j
        import session_crypto as sc
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"ILINK_SESSION_KEY": sc.generate_key()}):
                # U4-06 guard: save_session_encrypted refuses a session
                # without bot_token (the old {"token": ...} fixture was
                # never caught because the test was skipped without
                # cryptography installed).
                out = sc.save_session_encrypted(d, {"bot_token": "abc"})
                self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
                self.assertEqual(sc.load_session_encrypted(d), {"bot_token": "abc"})
                with open(os.path.join(d, "session.json"), "w", encoding="utf-8") as f:
                    _j.dump({"bot_token": "xyz"}, f)
                self.assertTrue(sc.migrate_session(d))
                self.assertFalse(os.path.exists(os.path.join(d, "session.json")))
                self.assertEqual(sc.load_session_encrypted(d), {"bot_token": "xyz"})
            open(os.path.join(d, "stray.tmp-123"), "w").write("x")
            with open(os.path.join(d, "future_feature.json"), "w") as f:
                _j.dump({}, f)
            os.chmod(os.path.join(d, "future_feature.json"), 0o644)
            problems = sc.check_data_dir_permissions(d)
            self.assertTrue(any("stray.tmp-123" in p for p in problems))
            self.assertTrue(any("future_feature.json" in p for p in problems))

    def test_rate_limiter_honours_ilink_data_dir(self):
        # E-26: the default data dir follows ILINK_DATA_DIR, so hook,
        # cron and worker share one rate_limit.json.
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"ILINK_DATA_DIR": d}):
                lim = ac.RateLimiter()
                self.assertEqual(lim.data_dir, os.path.abspath(d))
                self.assertTrue(lim.allow("s1", "other"))
            self.assertTrue(os.path.exists(os.path.join(d, "rate_limit.json")))

    def test_quick_command_data_dir_honours_env(self):
        # E-26 (features side): handle_quick_command with no data_dir
        # reads the todo file from ILINK_DATA_DIR, not the cwd.
        import datetime as _dt
        with tempfile.TemporaryDirectory() as d:
            today = _dt.datetime.now(features.TZ).strftime("%m月%d日")
            with open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8") as f:
                f.write(f"{today}\n背单词\n")
            with mock.patch.dict(os.environ, {"ILINK_DATA_DIR": d}):
                out = features.handle_quick_command("今日待办", sender_role="owner")
            self.assertIn("背单词", out)

    def test_privileged_command_descriptions_say_unconnected(self):
        # E-27: help must not list 订阅/取消订阅/安装更新 as if they
        # worked; the handler returns 未接通 for them.
        for cmd in ("订阅", "取消订阅", "安装更新"):
            self.assertTrue(features.QUICK_COMMANDS[cmd].startswith("未接通"), cmd)
        help_text = features.handle_quick_command("帮助", sender_role="owner")
        self.assertIn("未接通", help_text)

    def test_confirm_binding_corrupt_raises(self):
        # X-04: the confirmation lives in ONE file now
        # (pending_bindings.json). A corrupt pending file fails closed
        # (confirm returns False, no exception escapes to the worker);
        # a corrupt LEGACY binding_confirmations.json no longer blocks
        # confirmation at all -- confirm_binding does not read it.
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "pending_bindings.json"), "w").write("{broken")
            self.assertFalse(ac.confirm_binding(d, "B-1", "o1"))
            open(os.path.join(d, "binding_confirmations.json"), "w").write("{broken")
            # pending file is still corrupt: still False, not a raise.
            self.assertFalse(ac.confirm_binding(d, "B-1", "o1"))
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "binding_confirmations.json"), "w").write("{broken")
            ac.record_pending_binding(d, "B-1", "o1")
            self.assertTrue(ac.confirm_binding(d, "B-1", "o1"))


class TestDFixes(unittest.TestCase):
    """Tests for the D-group (usability & human feel) 7th-section fixes."""

    def test_humanize_splits_long_chinese_paragraph(self):
        # D-01: a long Chinese paragraph with no spaces after 。 used
        # to come back as one bubble; now it splits, content intact.
        text = ("今天天气不错适合出门散步。记得带伞明天可能有雨。"
                "晚上早点睡觉不要熬夜。明天早上七点半起床背单词。"
                "中午吃完饭休息半小时。下午去图书馆看书学习。")
        out = features.humanize_reply(text)
        self.assertGreaterEqual(len(out), 2)
        self.assertEqual("".join(out), text)
        self.assertTrue(all(len(b) <= 300 for b in out))

    def test_humanize_drops_banned_own_sentence(self):
        # D-02: a banned phrase that is its own sentence is dropped
        # without leaving an orphan "。" behind.
        out = features.humanize_reply("这道题要看条件。希望对你有帮助。明天继续。")
        joined = "".join(out)
        self.assertNotIn("希望对你有帮助", joined)
        self.assertNotIn("。。", joined)
        self.assertIn("明天继续", joined)

    def test_humanize_empty_returns_empty_list(self):
        # D-03: empty reply -> [] (send nothing), not a fake "收到".
        self.assertEqual(features.humanize_reply(""), [])
        self.assertEqual(features.humanize_reply("   "), [])

    def test_humanize_caps_long_sentence(self):
        # D-04: one 700-char sentence is capped per bubble, not merged
        # into a single giant third bubble; content is preserved.
        out = features.humanize_reply("这" * 700 + "。")
        self.assertTrue(all(len(b) <= 300 for b in out))
        self.assertEqual(sum(len(b) for b in out), 701)

    def test_humanize_keeps_decimals_and_spaces(self):
        # D-01/D-02: "3.14" is not split; the space after "e.g." survives.
        joined = "".join(features.humanize_reply("价格是 3.14 元，e.g. 这样。明天见。"))
        self.assertIn("3.14", joined)
        self.assertIn("e.g. 这样", joined)

    def test_is_identity_question(self):
        # D-20: the check runs on the USER's text, before generation.
        self.assertTrue(features.is_identity_question("你是不是AI？"))
        self.assertTrue(features.is_identity_question("你是真人吗"))
        self.assertFalse(features.is_identity_question("今天天气怎么样"))

    def test_media_helpers(self):
        # D-19: ready-made honest replies for voice/video; voice never sent.
        self.assertEqual(features.media_reply_for_inbound(3),
                         features.VOICE_RECEIVED_REPLY)
        self.assertIn("看不了画面", features.media_reply_for_inbound(5))
        self.assertIsNone(features.media_reply_for_inbound(1))
        self.assertFalse(features.can_send("语音"))
        self.assertTrue(features.can_send("文字"))
        self.assertEqual(features.media_failure_reply("no-such-reason"),
                         features.MEDIA_FAILURE_REPLIES["download_failed"])

    def test_keyword_question_no_approval(self):
        # D-09: a privacy question is refused only; an exact privileged
        # command is refused AND recorded for approval.
        reply, needs = ac.handle_for_role("他电话多少", "other")
        self.assertEqual(reply, ac.REFUSAL)
        self.assertFalse(needs)
        reply, needs = ac.handle_for_role("学习通进度", "other")
        self.assertEqual(reply, ac.REFUSAL)
        self.assertTrue(needs)

    def test_bot_directed_questions_pass(self):
        # D-10: asking the bot its own name / where it is is chat.
        for text in ("你叫什么", "你在哪", "你生日是什么时候", "告诉我你叫什么"):
            self.assertIsNone(ac.handle_for_role(text, "other")[0], text)
        # Asking about the owner still refuses.
        for text in ("你的名字是什么", "他叫什么", "你家在哪"):
            self.assertEqual(ac.handle_for_role(text, "other")[0], ac.REFUSAL, text)

    def test_dnd_aware_datetime_converts(self):
        # D-14: 15:00 UTC is 23:00 Shanghai (DND); 14:00 UTC is not.
        import datetime as _dt
        utc = _dt.timezone.utc
        self.assertTrue(features.is_dnd_now(_dt.datetime(2026, 12, 7, 15, 0, tzinfo=utc)))
        self.assertFalse(features.is_dnd_now(_dt.datetime(2026, 12, 7, 14, 0, tzinfo=utc)))

    def test_digest_greeting_cap_and_queued(self):
        # D-07/D-08: greeting follows the hour; sections cap at 1500;
        # drained queue items become a "夜里攒下的" section.
        import datetime as _dt
        now = _dt.datetime(2026, 12, 7, 15, 0, tzinfo=features.TZ)
        d = features.build_digest({"学习": "x"}, sender_role="owner", now=now)
        self.assertTrue(d.startswith("12月07日下午好"))
        long_d = features.build_digest({"学习": "x" * 5000}, sender_role="owner")
        self.assertLess(len(long_d), 2000)
        self.assertIn("只显示了前面一部分", long_d)
        qd = features.build_digest({"学习": "x"}, sender_role="owner",
                                   queued=["夜里消息1"])
        self.assertIn("夜里攒下的", qd)
        self.assertIn("夜里消息1", qd)

    def test_queue_corrupt_moved_aside(self):
        # D-12: a corrupt queue is moved aside, not silently wiped.
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "digest_queue.json")
            real_dnd = features.is_dnd_now
            features.is_dnd_now = lambda now=None: True
            try:
                self.assertTrue(features.queue_for_digest("first", q, "o1"))
                open(q, "w").write("{corrupt")
                self.assertTrue(features.queue_for_digest("second", q, "o1"))
            finally:
                features.is_dnd_now = real_dnd
            asides = [n for n in os.listdir(d) if ".corrupt-" in n]
            self.assertEqual(len(asides), 1)
            self.assertEqual(
                [i["text"] for i in __import__("json").loads(open(q).read())],
                ["second"])

    def test_todo_directory_and_huge_file(self):
        # D-21: a todo path that is a directory must not raise; a huge
        # file is truncated with a marker.
        import datetime as _dt
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "todo_today.txt"))
            self.assertIn("还没读到",
                          features.handle_quick_command("今日待办", data_dir=d,
                                                        sender_role="owner"))
        with tempfile.TemporaryDirectory() as d:
            today = _dt.datetime.now(features.TZ).strftime("%m月%d日")
            with open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8") as f:
                f.write(f"{today}\n" + "x" * 5000)
            out = features.handle_quick_command("今日待办", data_dir=d,
                                                sender_role="owner")
            self.assertIn("只显示了前面一部分", out)

    def test_redact_glued_labels(self):
        # D-22: \b broke redaction when the label is glued to the number
        # ("身份证110101..."); a spaced 15-digit order number is kept.
        self.assertNotIn("999999199901019999",
                         ac.redact_for_non_owner("身份证999999199901019999"))
        self.assertNotIn("010-12345678",
                         ac.redact_for_non_owner("座机010-12345678"))
        self.assertNotIn("wxid_ab12",
                         ac.redact_for_non_owner("微信wxid_ab12"))
        self.assertNotIn("269999999999",
                         ac.redact_for_non_owner("学号269999999999"))
        self.assertIn("123456789012345",
                      ac.redact_for_non_owner("单号 123456789012345"))

    def test_digest_cli(self):
        # D-15: the digest CLI prints a digest (exit 0), exits 1 with
        # no stdout on an empty digest, and drains --queue.
        import contextlib
        import io
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            sec = os.path.join(d, "sections.json")
            with open(sec, "w", encoding="utf-8") as f:
                _j.dump({"学习": "背单词", "生活": "买菜"}, f)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = features.main(["--digest", sec])
            self.assertEqual(rc, 0)
            self.assertIn("背单词", buf.getvalue())
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = features.main(["--digest", os.path.join(d, "nope.json")])
            self.assertEqual(rc, 1)
            self.assertEqual(buf.getvalue(), "")

    def test_append_correction_owner_only(self):
        # D-26: only the owner's corrections are recorded, at 0600.
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(ac.append_correction(d, "sis", "你说错了", role="other"))
            self.assertFalse(os.path.exists(os.path.join(d, "corrections.md")))
            self.assertTrue(ac.append_correction(d, "o1", "昨天说的日期错了"))
            p = os.path.join(d, "corrections.md")
            self.assertIn("昨天说的日期错了", open(p, encoding="utf-8").read())
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_subscribe_help_consistent(self):
        # D-06: 帮助 no longer says "未接通" and "走上游流程" about the
        # same command without explaining which side is which.
        for cmd in ("订阅", "取消订阅", "安装更新"):
            self.assertTrue(features.QUICK_COMMANDS[cmd].startswith("未接通"), cmd)
            self.assertIn("上游", features.QUICK_COMMANDS[cmd], cmd)
        help_text = features.handle_quick_command("帮助", sender_role="owner")
        self.assertIn("走上游流程", help_text)

    def test_rate_limit_reply_constant(self):
        # D-13: the one throttled reply exists, so the worker does not
        # have to invent wording per message.
        self.assertTrue(features.RATE_LIMIT_REPLY)
        self.assertIn("太快", features.RATE_LIMIT_REPLY)


class TestAFixes(unittest.TestCase):
    """A-group (security) tests, 2026-12-07. 5 passes, security aspect."""

    def test_p18_tag_allowlist(self):
        # A-01: update-to tag must be charset-allowlisted; the patch
        # string is applied to a synthetic cmd_update_to fragment and
        # the resulting condition is executed over 15 tags.
        import re
        import apply_hardening as ah
        p18 = [p for p in ah.PATCHES if p[0] == "P18-update-tag-allowlist"]
        self.assertEqual(len(p18), 1)
        old, new = p18[0][1], p18[0][2]
        snippet = ('    tag = (tag or "").strip()\n'
                   '    if not tag or "/" in tag or ".." in tag:\n'
                   '        print("UPDATE_FAILED:bad_tag")\n'
                   '        return 1\n')
        self.assertEqual(snippet.count(old), 1)
        patched = snippet.replace(old, new, 1)
        body = patched.replace('print("UPDATE_FAILED:bad_tag")', 'return "bad"')
        body = body.replace("return 1", 'return "bad"')
        src = "def _check(tag):\n" + body + '    return "ok"\n'
        ns = {"re": re}
        exec(compile(src, "<p18-test>", "exec"), ns)
        check = ns["_check"]
        for tag in ("v1.3.2", "1.3.2", "1.3.2-rc1", "v1.3.2_beta"):
            self.assertEqual(check(tag), "ok", tag)
        for tag in ("", ".", "a/b", "..", "../x", "1.3.2?x=1", "1.3.2#frag",
                    "1.3.2%2e%2e", "1.3.2@evil", "1.3.2+build", "1.3.2 foo"):
            self.assertEqual(check(tag), "bad", tag)
        # HARDENED_PATCHES marker moved to P1-P22 with P20-P22.
        self.assertIn('"P1-P22"', open(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                         "apply_hardening.py"), encoding="utf-8").read())

    def test_approval_bad_typed_fields_do_not_crash(self):
        # A-02: a parseable approval file with wrong-typed fields must
        # not crash record/decide/is_approved/prune.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            bad = [{"sender_id": "s", "command": "c", "status": "pending",
                    "expires_at": "soon", "asked_at": "x", "decided_at": "y",
                    "request_id": "APR-old", "note": "extra key"}]
            open(os.path.join(d, "approval_requests.json"), "w").write(_j.dumps(bad))
            r = ac.record_approval(d, "s", "c")  # bad expiry counts as expired
            self.assertNotEqual(r.request_id, "APR-old")
            self.assertFalse(ac.is_approved(d, "s", "c"))
            self.assertTrue(ac.decide_approval(d, r.request_id, True))
            self.assertTrue(ac.is_approved(d, "s", "c"))
            ac.prune_approvals(d)  # must not raise on the bad record

    def test_window_functions_bad_types(self):
        # A-02: subscribe/update window files with bad-typed timestamps
        # fail closed (False) instead of raising.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "subscribe_ask.json"), "w").write(
                _j.dumps({"owner_id": "o1", "asked_at": "soon"}))
            self.assertFalse(ac.subscribe_ask_active(d, "o1"))
            open(os.path.join(d, "update_offer.json"), "w").write(
                _j.dumps({"tag": "v1", "owners": ["o1"], "offered_at": "soon"}))
            self.assertFalse(ac.update_offer_active(d, "o1"))

    def test_pending_binding_flow(self):
        # E-18 first half: a binding number only confirms if issued.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(ac.record_pending_binding(d, "", "o1"))
            self.assertFalse(ac.record_pending_binding(d, "B-9", ""))
            self.assertTrue(ac.record_pending_binding(d, "B-9", "o1"))
            self.assertTrue(ac.record_pending_binding(d, "B-9", "o1"))  # idempotent
            self.assertFalse(ac.record_pending_binding(d, "B-9", "o2"))  # other owner
            self.assertTrue(ac.confirm_binding(d, "B-9", "o1"))
            self.assertFalse(ac.confirm_binding(d, "B-9", "o2"))
            # Expired pending never confirms.
            now = int(__import__("time").time())
            open(os.path.join(d, "pending_bindings.json"), "w").write(_j.dumps(
                [{"binding_number": "B-OLD", "owner_id": "o1",
                  "created_at": now - 7200, "expires_at": now - 3600,
                  "status": "pending"}]))
            self.assertFalse(ac.confirm_binding(d, "B-OLD", "o1"))

    def test_drain_drops_future_dated_items(self):
        # A-10: a future-dated queued_at must not pass the 24h window.
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "digest_queue.json")
            real = features.is_dnd_now
            features.is_dnd_now = lambda now=None: True
            try:
                self.assertTrue(features.queue_for_digest("night", q, "o1"))
            finally:
                features.is_dnd_now = real
            items = _j.loads(open(q, encoding="utf-8").read())
            items[0]["queued_at"] = "2099-01-01T00:00:00+08:00"
            open(q, "w", encoding="utf-8").write(_j.dumps(items))
            self.assertEqual(features.drain_digest_queue(q, "o1"), [])

    def test_digest_queue_concurrent_enqueue(self):
        # E-13 residual: concurrent enqueue under the shared lock loses
        # no items (4 threads x 25 = 100, the cap).
        import threading
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "q.json")
            real = features.is_dnd_now
            features.is_dnd_now = lambda now=None: True
            try:
                def worker(n):
                    for i in range(25):
                        features.queue_for_digest(f"m{n}-{i}", q, "o1")
                ts = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
                [t.start() for t in ts]
                [t.join() for t in ts]
            finally:
                features.is_dnd_now = real
            self.assertEqual(len(features.consume_digest_queue(q)), 100)

    def test_todo_truncation(self):
        # A-11: the todo return must be bounded. D-21 already bounds it
        # (read at most 4000 chars + "只显示了前面一部分" marker); the
        # A-group re-check confirms that cap here, and deliberately does
        # NOT add a second, differently-worded 2000-char cut -- one
        # marker, one limit.
        import datetime as _dt
        with tempfile.TemporaryDirectory() as d:
            today = _dt.datetime.now(features.TZ).strftime("%m月%d日")
            open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8").write(
                today + "\n" + "x" * 5000)
            out = features.handle_quick_command("今日待办", data_dir=d,
                                                sender_role="owner")
            self.assertIn("只显示了前面一部分", out)
            self.assertLessEqual(len(out), 4030)

    def test_session_crypto_markers(self):
        # A-04/A-05/A-06/A-07: cryptography is not installed in this VM,
        # so session_crypto cannot be imported here; pin the fixes by
        # source markers instead (the E-group suite skips the live
        # round-trip test here for the same reason).
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "session_crypto.py"),
                   encoding="utf-8").read()
        self.assertIn("ILINK_SESSION_KEY_FILE", src)
        self.assertIn("session file too large", src)
        self.assertIn("is_symlink", src)
        self.assertIn("changed during migration", src)
        self.assertIn("send_audit.jsonl", src)
        self.assertIn("*.jsonl", src)


class TestRound8Fixes(unittest.TestCase):
    """Round-8 (5-pass x 5) fixes: version collision, canonical approval,
    random approval ids, one-time approval, identity gate, todo marks,
    digest freshness, empty-session save guard."""

    def test_version_bump_is_1_3_2_1_not_1_3_3(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "apply_hardening.py"),
                   encoding="utf-8").read()
        self.assertIn('VERSION = "1.3.2.1"', src)
        self.assertNotIn('VERSION = "1.3.3"', src)

    def test_canonical_command(self):
        self.assertEqual(ac.canonical_command("帮我订阅一下"), "订阅")
        self.assertEqual(ac.canonical_command("天气 南宁"), "天气")
        self.assertEqual(ac.canonical_command("订阅"), "订阅")

    def test_approval_ids_are_random(self):
        ids = {ac.ApprovalRequest(sender_id="s", command="订阅", asked_at=1700000000).request_id
               for _ in range(5)}
        self.assertEqual(len(ids), 5)

    def test_approval_is_one_time(self):
        with tempfile.TemporaryDirectory() as d:
            req = ac.record_approval(d, "sister", "订阅")
            self.assertTrue(ac.decide_approval(d, req.request_id, True))
            self.assertTrue(ac.is_approved(d, "sister", "订阅"))
            self.assertTrue(ac.consume_approval(d, "sister", "订阅"))
            self.assertFalse(ac.is_approved(d, "sister", "订阅"))

    def test_identity_question_long_message_not_swallowed(self):
        self.assertFalse(features.is_identity_question("你是不是 AI 做的 PPT？这个 PPT 有十页，第三页要改一下"))
        self.assertTrue(features.is_identity_question("你是 AI 吗"))

    def test_todo_marks_include_today_word(self):
        import datetime as _dt
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "todo_today.txt"), "w", encoding="utf-8").write("今天\n背单词")
            out = features.handle_quick_command("今日待办", data_dir=d, sender_role="owner")
            self.assertIn("背单词", out)

    def test_digest_sections_stale_rejected(self):
        import time as _time
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            open(p, "w", encoding="utf-8").write('{"学习": "背单词"}')
            old = _time.time() - 40 * 3600
            os.utime(p, (old, old))
            with self.assertRaises(RuntimeError):
                features.load_digest_sections(p)

    def test_build_digest_utc_now_converted_to_shanghai(self):
        import datetime as _dt
        out = features.build_digest({"学习": "背单词"}, "owner", [],
                                    now=_dt.datetime(2026, 12, 7, 15, 0, tzinfo=_dt.timezone.utc))
        self.assertIn("晚上好", out)  # 15:00 UTC = 23:00 Shanghai (F1-13/D2-22)

    def test_rate_limiter_creates_missing_data_dir(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "newdata")
            rl = ac.RateLimiter(data_dir=missing)
            self.assertTrue(rl.allow("sister", "other"))  # R4h regression

    def test_save_empty_session_refused(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "session_crypto.py"),
                   encoding="utf-8").read()
        self.assertIn('refusing to save empty session', src)
        self.assertIn("is_symlink", src)


class TestRound9PriorityFixes(unittest.TestCase):
    """Tests for the 9th-round priority fixes (U4-01, X-01, X-04,
    D2-01 wiring, F5-01 porting) and the §6-§8 sweep fixes."""

    # --- U4-01: verify_hardening ---
    def _fake_hardened_ilink(self, d, wipe=()):
        import verify_hardening as vh
        lines = [f'VERSION = "{vh.EXPECTED_VERSION}"',
                 'HARDENED_BUILD = "hardened"',
                 'HARDENED_PATCHES = "P1-P22"']
        for marker, _patch, _why in vh.CRITICAL_MARKERS:
            if marker in ("VERSION = \"1.3.2.1\"", 'HARDENED_BUILD = "hardened"',
                          'HARDENED_PATCHES = "P1-P22"'):
                continue
            lines.append(f"# marker: {marker}")
        text = "\n".join(lines) + "\n"
        for w in wipe:
            text = text.replace(w, "WIPED", 1)
        p = os.path.join(d, "ilink.py")
        open(p, "w", encoding="utf-8").write(text)
        return p

    def test_verify_ok_on_hardened_fake(self):
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            self._fake_hardened_ilink(d)
            ok, problems, _w, _r = vh.verify_hardening(d)
            self.assertTrue(ok, problems)
            self.assertEqual(problems, [])

    def test_verify_fails_when_p1_wiped(self):
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            self._fake_hardened_ilink(d, wipe=("UPDATE_FAILED:verify:hash_missing",))
            ok, problems, _w, _r = vh.verify_hardening(d)
            self.assertFalse(ok)
            self.assertTrue(any("P1" in p for p in problems))
            alarm = vh.alarm_text(problems, d)
            self.assertIn("已经停下了", alarm)
            self.assertIn("bak-hardened", alarm)

    def test_verify_fails_on_wrong_version(self):
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ilink.py")
            open(p, "w", encoding="utf-8").write('VERSION = "1.3.2"\n')
            ok, problems, _w, _r = vh.verify_hardening(d)
            self.assertFalse(ok)
            self.assertTrue(any("1.3.2" in p for p in problems))

    def test_verify_fails_on_upstream_agents(self):
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            self._fake_hardened_ilink(d)
            open(os.path.join(d, "AGENTS.md"), "w", encoding="utf-8").write(
                "# upstream contract\nnothing hardened here\n")
            ok, problems, _w, _r = vh.verify_hardening(d)
            self.assertFalse(ok)
            self.assertTrue(any("AGENTS.md" in p for p in problems))

    def test_prune_backups_keeps_newest_and_refuses_when_wiped(self):
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            self._fake_hardened_ilink(d)
            b1 = os.path.join(d, "ilink.py.bak-1")
            b2 = os.path.join(d, "ilink.py.bak-2")
            open(b1, "w").write("old")
            open(b2, "w").write("new")
            import time as _t
            os.utime(b1, (1000000000, 1000000000))
            os.utime(b2, (1700000000, 1700000000))
            self.assertEqual(vh.prune_backups(d), 1)
            self.assertFalse(os.path.exists(b1))
            self.assertTrue(os.path.exists(b2))
            # Wiped bridge: pruning must refuse (do not destroy rollback).
            open(os.path.join(d, "ilink.py"), "w").write('VERSION = "1.3.2"\n')
            open(os.path.join(d, "ilink.py.bak-3"), "w").write("x")
            self.assertEqual(vh.prune_backups(d), 0)
            self.assertTrue(os.path.exists(os.path.join(d, "ilink.py.bak-3")))

    # --- X-01 / D-11: window decisions only for the owner ---
    def test_window_decision_owner_only(self):
        import json as _j
        import time as _t
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "subscribe_ask.json"), "w") as f:
                _j.dump({"owner_id": "owner1", "asked_at": int(_t.time())}, f)
            # Owner bare affirmative inside their own window: decision.
            self.assertTrue(ac.is_window_decision("好", "owner", "owner1", d))
            # Non-owner bare affirmative in the OWNER's window: never.
            self.assertFalse(ac.is_window_decision("好", "other", "sister1", d))
            self.assertFalse(ac.is_window_decision("订阅", "other", "sister1", d))
            # Owner privileged phrase is a decision even without window.
            self.assertTrue(ac.is_window_decision("订阅", "owner", "owner1", d))
            # Owner bare affirmative with NO window: not a decision.
            with tempfile.TemporaryDirectory() as d2:
                self.assertFalse(ac.is_window_decision("好", "owner", "owner1", d2))
            # Detector flags the dangerous case explicitly: a non-owner
            # saying "好" -- or "订阅" -- during the owner's window.
            self.assertTrue(ac.non_owner_affirmative_in_owner_window("好", "other", "owner1", d))
            self.assertTrue(ac.non_owner_affirmative_in_owner_window("订阅", "other", "owner1", d))
            self.assertFalse(ac.non_owner_affirmative_in_owner_window("你好", "other", "owner1", d))

    def test_handle_for_role_with_windows_uses_gate(self):
        import json as _j
        import time as _t
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "subscribe_ask.json"), "w") as f:
                _j.dump({"owner_id": "owner1", "asked_at": int(_t.time())}, f)
            _reply, is_decision = ac.handle_for_role_with_windows("好", "other", "sister1", d)
            self.assertFalse(is_decision)
            _reply, is_decision = ac.handle_for_role_with_windows("好", "owner", "owner1", d)
            self.assertTrue(is_decision)

    # --- X-04: single-file atomic binding ---
    def test_binding_single_file_no_second_write(self):
        with tempfile.TemporaryDirectory() as d:
            ac.record_pending_binding(d, "B-1", "o1")
            self.assertTrue(ac.confirm_binding(d, "B-1", "o1"))
            self.assertTrue(ac.is_binding_confirmed(d, "B-1", "o1"))
            self.assertFalse(os.path.exists(os.path.join(d, "binding_confirmations.json")))
            # Crash simulation: confirm again after the "second write"
            # would have happened -- still confirmed, no deadlock.
            self.assertTrue(ac.confirm_binding(d, "B-1", "o1"))
            self.assertTrue(ac.is_binding_confirmed(d, "B-1", "o1"))

    def test_binding_prune_expired_pending(self):
        import json as _j
        import time as _t
        with tempfile.TemporaryDirectory() as d:
            now = int(_t.time())
            ac.record_pending_binding(d, "B-1", "o1")
            with open(os.path.join(d, "pending_bindings.json"), "w") as f:
                _j.dump([{"binding_number": "B-1", "owner_id": "o1",
                          "created_at": now - 7200, "expires_at": now - 3600,
                          "status": "pending"}], f)
            self.assertEqual(ac.prune_pending_bindings(d), 1)
            self.assertFalse(ac.confirm_binding(d, "B-1", "o1"))

    def test_legacy_confirmation_still_read(self):
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "binding_confirmations.json"), "w") as f:
                _j.dump([{"binding_number": "B-OLD", "owner_id": "o1",
                          "confirmed_at": 1700000000}], f)
            self.assertTrue(ac.is_binding_confirmed(d, "B-OLD", "o1"))
            self.assertFalse(ac.is_binding_confirmed(d, "B-OLD", "o2"))

    # --- E-28: format version stamping ---
    def test_format_version_stamped_and_future_rejected(self):
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            ac.record_approval(d, "s1", "订阅")
            recs = _j.loads(open(os.path.join(d, "approval_requests.json")).read())
            self.assertEqual(recs[0].get("_format_version"), ac.FORMAT_VERSION)
            with open(os.path.join(d, "approval_requests.json"), "w") as f:
                _j.dump([{"sender_id": "s", "command": "订阅",
                          "request_id": "APR-x", "asked_at": 1,
                          "status": "pending", "expires_at": 9999999999,
                          "_format_version": 99}], f)
            with self.assertRaises(RuntimeError):
                ac._load_approvals(__import__("pathlib").Path(d) / "approval_requests.json")

    # --- R5-08: outbound file guard ---
    def test_validate_send_path(self):
        with tempfile.TemporaryDirectory() as d:
            media = os.path.join(d, "media")
            os.makedirs(media)
            good = os.path.join(media, "photo.jpg")
            open(good, "w").write("x")
            self.assertEqual(str(ac.validate_send_path(good, d)), os.path.realpath(good))
            with self.assertRaises(ValueError):
                ac.validate_send_path(os.path.join(d, "session.json"), d)
            with self.assertRaises(ValueError):
                ac.validate_send_path("/etc/passwd", d)
            with self.assertRaises(ValueError):
                ac.validate_send_path(os.path.join(media, "missing.jpg"), d)
            # Symlink escaping the media dir is rejected.
            link = os.path.join(media, "escape.jpg")
            os.symlink("/etc/passwd", link)
            with self.assertRaises(ValueError):
                ac.validate_send_path(link, d)

    # --- C-13 residual: sliding-window rate limit ---
    def test_rate_limit_sliding_window_no_boundary_burst(self):
        with tempfile.TemporaryDirectory() as d:
            lim = ac.RateLimiter(owner_per_minute=30, other_per_minute=2, data_dir=d)
            self.assertTrue(lim.allow("s1", "other"))
            self.assertTrue(lim.allow("s1", "other"))
            self.assertFalse(lim.allow("s1", "other"))  # 3rd within 60s denied
            import json as _j
            raw = _j.loads(open(os.path.join(d, "rate_limit.json")).read())
            self.assertIn("events", raw)  # new format, not flat buckets

    def test_rate_limit_old_flat_format_treated_as_empty(self):
        import json as _j
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "rate_limit.json"), "w") as f:
                _j.dump({"garbage-no-colon": 5, "a:b:c": 3}, f)
            self.assertTrue(ac.RateLimiter(data_dir=d).allow("s1", "other"))

    # --- C-18: stale lock cleanup ---
    def test_cleanup_stale_lock_only_when_free(self):
        with tempfile.TemporaryDirectory() as d:
            lp = os.path.join(d, "x.json.lock")
            open(lp, "w").write("")
            self.assertTrue(ac.cleanup_stale_lock(__import__("pathlib").Path(lp)))
            self.assertFalse(os.path.exists(lp))
            self.assertFalse(ac.cleanup_stale_lock(__import__("pathlib").Path(lp)))

    # --- D-25: code blocks split without breaking code ---
    def test_humanize_splits_code_block(self):
        code = "```python\n" + "\n".join(f"line_{i} = {i}" for i in range(60)) + "\n```"
        parts = features.humanize_reply(code)
        self.assertTrue(len(parts) > 1)
        for p in parts:
            self.assertLessEqual(len(p), features.HUMAN_CHAT_STYLE["max_bubble_chars"])
            self.assertTrue(p.startswith("```"))
            self.assertTrue(p.rstrip().endswith("```"))
        joined = "\n".join(p.replace("```python", "```").replace("```", "") for p in parts)
        for i in range(60):
            self.assertIn(f"line_{i} = {i}", joined)

    # --- C-19: voice gate ---
    def test_voice_gate_non_owner_only(self):
        self.assertEqual(features.voice_message_gate("other"), features.VOICE_RECEIVED_REPLY)
        self.assertIsNone(features.voice_message_gate("owner"))

    # --- B7-12: lease touch ---
    def test_touch_lease(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "processing.json")
            self.assertFalse(features.touch_lease(p))
            open(p, "w").write("{}")
            self.assertTrue(features.touch_lease(p))

    # --- E-14: corrupt digest queue moved aside, not silently cleared ---
    def test_consume_corrupt_digest_queue_moved_aside(self):
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, "digest_queue.json")
            open(q, "w").write("{broken")
            self.assertEqual(features.consume_digest_queue(q), [])
            asides = [n for n in os.listdir(d) if n.startswith("digest_queue.json.corrupt-")]
            self.assertEqual(len(asides), 1)

    # --- D2-01: encrypted session store wiring ---
    def test_encrypted_session_store_wiring(self):
        # session_crypto imports cryptography at module level, so check
        # availability BEFORE importing it, or this errors instead of
        # skipping on a machine without the package.
        if __import__("importlib").util.find_spec("cryptography") is None:
            self.skipTest("cryptography not installed")
        import session_crypto as sc
        with tempfile.TemporaryDirectory() as d:
            store = sc.EncryptedSessionStore(d)
            self.assertFalse(store.is_wired())
            self.assertEqual(store.wiring_status()["wired"], False)
            with mock.patch.dict(os.environ, {"ILINK_SESSION_KEY": sc.generate_key()}):
                store.save({"bot_token": "tok123"})
                self.assertTrue(store.is_wired())
                self.assertEqual(store.load(), {"bot_token": "tok123"})
                self.assertFalse(store.plaintext_exists())
                with self.assertRaises(ValueError):
                    store.save({})
                with self.assertRaises(ValueError):
                    store.save({"token": "no-bot-token"})
            # No key -> fail closed, never falls back to plaintext.
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ILINK_SESSION_KEY", None)
                os.environ.pop("ILINK_SESSION_KEY_FILE", None)
                with self.assertRaises(RuntimeError):
                    store.load()

    def test_wire_session_store_migrates_plaintext(self):
        import json as _j
        if __import__("importlib").util.find_spec("cryptography") is None:
            self.skipTest("cryptography not installed")
        import session_crypto as sc
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "session.json"), "w") as f:
                _j.dump({"bot_token": "tok9"}, f)
            with mock.patch.dict(os.environ, {"ILINK_SESSION_KEY": sc.generate_key()}):
                status = sc.wire_session_store(d)
                self.assertTrue(status["migrated"])
                self.assertTrue(status["wired"])
                self.assertFalse(status["plaintext_exists"])
                # Second call is a no-op.
                status2 = sc.wire_session_store(d)
                self.assertFalse(status2["migrated"])

    # --- F5-01: upgrade porting check ---
    def test_upgrade_porting_all_apply_on_anchors(self):
        import apply_hardening as ah
        import upgrade_porting as up
        with tempfile.TemporaryDirectory() as d:
            text = "\n".join(old for _n, old, _nw in ah.PATCHES)
            text += "\n" + "\n".join(old for _n, old, _nw in ah.PATCHES_ALL)
            p = os.path.join(d, "new-ilink.py")
            open(p, "w", encoding="utf-8").write(text)
            ok, report = up.check_portability(p)
            self.assertTrue(ok, [r for r in report if r["status"] != "APPLIES"])
            # Empty file: nothing applies.
            p2 = os.path.join(d, "empty.py")
            open(p2, "w").write("# nothing here\n")
            ok3, report3 = up.check_portability(p2)
            self.assertFalse(ok3)
            self.assertTrue(all(r["status"] == "MISSING" for r in report3))

    # --- P19: session wiring patch (text-only, on a fake file) ---
    def test_patch_session_wiring_on_fake_file(self):
        import patch_session_wiring as psw
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ilink.py")
            text = ('VERSION = "1.3.2.1"\nHARDENED_BUILD = "hardened"\n'
                    + psw.LOAD_ANCHOR + "\n\n" + psw.SAVE_ANCHOR + "\n")
            open(p, "w", encoding="utf-8").write(text)
            self.assertEqual(psw.main([p]), 0)
            written = open(p, encoding="utf-8").read()
            self.assertIn("hardened P19", written)
            self.assertIn('SESSION_FILE + ".enc"', written)
            self.assertTrue(os.path.exists(os.path.join(d, "ilink.py.bak-session-wiring")))
            # Second run refuses (already wired).
            self.assertNotEqual(psw.main([p]), 0)

    def test_patch_session_wiring_refuses_unpatched(self):
        import patch_session_wiring as psw
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ilink.py")
            open(p, "w").write('VERSION = "1.3.2"\n')
            self.assertNotEqual(psw.main([p]), 0)
            self.assertFalse(os.path.exists(os.path.join(d, "ilink.py.bak-session-wiring")))


class TestStickers(unittest.TestCase):
    """Sticker (表情包) feature: sent as upstream IMAGE (type 2), never
    as a native emoji-store sticker (no such item type exists)."""

    def _pack(self, d):
        sdir = os.path.join(d, "stickers")
        os.makedirs(sdir)
        for name in ("开心.png", "委屈.jpg", "哈哈.gif"):
            with open(os.path.join(sdir, name), "wb") as f:
                f.write(b"\x89PNG" + b"x" * 10)
        return sdir

    def test_list_and_find(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(features.list_stickers(d), [])
            self._pack(d)
            self.assertEqual(features.list_stickers(d), ["哈哈", "委屈", "开心"])
            self.assertTrue(str(features.find_sticker("开心", d)).endswith("开心.png"))
            self.assertTrue(str(features.find_sticker("委", d)).endswith("委屈.jpg"))
            self.assertIsNone(features.find_sticker("没有这个", d))
            self.assertIsNone(features.find_sticker("", d))

    def test_find_by_tags_file(self):
        with tempfile.TemporaryDirectory() as d:
            self._pack(d)
            with open(os.path.join(d, "stickers", "stickers.json"), "w") as f:
                f.write('{"开心": ["高兴", "happy"]}')
            self.assertTrue(str(features.find_sticker("happy", d)).endswith("开心.png"))

    def test_validate_rejects_escape_and_bad_ext(self):
        with tempfile.TemporaryDirectory() as d:
            sdir = self._pack(d)
            ok, _ = features.validate_sticker_path(os.path.join(sdir, "开心.png"), d)
            self.assertTrue(ok)
            # Outside the sticker dir (e.g. a credential file).
            with open(os.path.join(d, "session.json"), "w") as f:
                f.write("{}")
            ok, reason = features.validate_sticker_path(os.path.join(d, "session.json"), d)
            self.assertFalse(ok)
            # Symlink escaping the sticker dir.
            outside = os.path.join(d, "outside.png")
            with open(outside, "wb") as f:
                f.write(b"x")
            link = os.path.join(sdir, "evil.png")
            os.symlink(outside, link)
            ok, _ = features.validate_sticker_path(link, d)
            self.assertFalse(ok)

    def test_sticker_reply_flow(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(features.sticker_reply("你好呀", d))
            self.assertEqual(features.sticker_reply("发表情", d)["kind"], "help")
            self._pack(d)
            r = features.sticker_reply("发表情 开心", d, sender_role="other")
            self.assertEqual(r["kind"], "send_image")
            self.assertTrue(r["path"].endswith("开心.png"))
            self.assertEqual(features.sticker_reply("表情", d)["kind"], "list")
            self.assertEqual(features.sticker_reply("发表情 不存在", d)["kind"], "not_found")
            # Non-owner may receive a sticker reply in chat (no owner data).
            self.assertEqual(features.sticker_reply("发表情 哈哈", d, sender_role="other")["kind"], "send_image")

    def test_sticker_ilink_args(self):
        with tempfile.TemporaryDirectory() as d:
            sdir = self._pack(d)
            argv = features.sticker_ilink_args(os.path.join(sdir, "开心.png"),
                                               "to1", "ctx1", key="sticker-开心", data_dir=d)
            self.assertEqual(argv[:3], ["send-image", "to1", "ctx1"])
            self.assertTrue(argv[3].endswith("开心.png"))
            self.assertEqual(argv[4:], ["--key", "sticker-开心"])
            with self.assertRaises(ValueError):
                features.sticker_ilink_args(os.path.join(d, "session.json"),
                                            "to1", "ctx1", data_dir=d)


class TestP20P21P22(unittest.TestCase):
    """Tests for P20-P22 (2026-12-07): close the verify gap.

    Before this round apply_hardening.py only patched to P18 while
    verify_hardening.py required P1-P22, so a freshly patched file
    failed its own self-check. These tests pin the three patches:
    markers in a patched fake file, and the P20 redirect guard
    actually blocking a cross-host redirect (local HTTP servers,
    no external network).
    """

    def _patched_fake(self):
        import apply_hardening as ah
        parts = ['VERSION = "1.3.2"', "import random", ""]
        for name, old, _new in ah.PATCHES:
            parts.append(old)
        for _name, old, _new in ah.PATCHES_ALL:
            parts.append("x = " + old)
        return "\n".join(parts) + "\n"

    def test_p20_p21_p22_markers_in_patched_fake(self):
        import apply_hardening as ah
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "ilink.py")
            open(fake, "w", encoding="utf-8").write(self._patched_fake())
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["apply_hardening", fake]):
                with contextlib.redirect_stdout(buf):
                    rc = ah.main()
            out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            self.assertIn("PATCHED: P20-no-cross-host-redirect", out)
            self.assertIn("PATCHED: P21-ledger-ttl-7d", out)
            self.assertIn("PATCHED: P22-no-release-notes-excerpt", out)
            written = open(fake, encoding="utf-8").read()
            self.assertIn("_NoCrossHostRedirect", written)
            self.assertIn("SEND_LEDGER_TTL = 7 * 86400", written)
            self.assertNotIn("SEND_LEDGER_TTL = 86400", written)
            self.assertIn('excerpt = ""  # hardened', written)
            self.assertNotIn("excerpt = body[:800]", written)
            self.assertIn('HARDENED_PATCHES = "P1-P22"', written)

    def test_p20_redirect_guard_blocks_cross_host(self):
        # Extract the _NoCrossHostRedirect class from the actual P20
        # patch text (not a copy), exec only that class, and prove it
        # blocks a cross-host redirect while allowing a same-host one.
        import apply_hardening as ah
        import http.server
        import threading
        import urllib.request
        import urllib.error
        new = dict((n, nw) for n, _o, nw in ah.PATCHES)["P20-no-cross-host-redirect"]
        start = new.index("class _NoCrossHostRedirect")
        end = new.index("urllib.request.install_opener")
        # ns must map "urllib" to the TOP-LEVEL urllib package, so
        # urllib.request.HTTPRedirectHandler resolves; passing
        # urllib.request itself made it urllib.request.request.
        import urllib as _urllib_top
        ns = {"urllib": _urllib_top}
        exec(compile(new[start:end], "<p20-test>", "exec"), ns)
        guard = ns["_NoCrossHostRedirect"]
        opener = urllib.request.build_opener(guard)

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/cross":
                    self.send_response(302)
                    self.send_header("Location", "http://example.com/b")
                    self.end_headers()
                elif self.path == "/same":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_address[1]
            with self.assertRaises(urllib.error.HTTPError) as cm:
                opener.open(f"http://127.0.0.1:{port}/cross", timeout=5)
            self.assertIn("cross-host redirect refused", str(cm.exception))
            self.assertEqual(
                opener.open(f"http://127.0.0.1:{port}/same", timeout=5).read(), b"ok")
        finally:
            srv.shutdown()

    def test_verify_ok_on_patched_fake(self):
        # End-to-end of the reported bug: patch a fake, then the
        # self-check that used to fail must now pass.
        import verify_hardening as vh
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "ilink.py")
            open(fake, "w", encoding="utf-8").write(self._patched_fake())
            import apply_hardening as ah
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["apply_hardening", fake]):
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(ah.main(), 0, buf.getvalue())
            # verify_hardening also checks the hook script if present;
            # no hook in this dir, so that check is a warning only.
            # fcntl is available on Linux, ILINK_CLIENT is unset here.
            ok, problems, _w, _r = vh.verify_hardening(d)
            self.assertTrue(ok, problems)


class TestBatch1CountdownSentenceRps(unittest.TestCase):
    """持续开发第 1 批：倒计时 / 每日一句 / 猜拳。"""

    def test_countdown_fixed_date(self):
        import features as f
        import datetime as dt
        today = dt.date(2026, 12, 7)
        self.assertEqual(f.countdown_days("2026-12-25", today), 18)
        self.assertEqual(f.countdown_days("2026年12月25日", today), 18)
        self.assertEqual(f.countdown_days("2026-12-07", today), 0)
        self.assertEqual(f.countdown_days("2026-12-01", today), -6)
        self.assertIsNone(f.countdown_days("2026-02-30", today))
        self.assertIsNone(f.countdown_days("下个月", today))

    def test_countdown_preset_new_year_rolls_over(self):
        import features as f
        import datetime as dt
        # 12 月 7 日问元旦：算明年 1 月 1 日
        self.assertEqual(f.countdown_days("元旦", dt.date(2026, 12, 7)), 25)
        self.assertEqual(f.countdown_days("圣诞节", dt.date(2026, 12, 7)), 18)

    def test_daily_sentence_same_day_same_line(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.daily_sentence(d), f.daily_sentence(d))
        self.assertIn(f.daily_sentence(d), f.DAILY_SENTENCES)

    def test_rps_result_consistent(self):
        import features as f
        for choice in ("石头", "剪刀", "布"):
            out = f.play_rps(choice)
            self.assertIn(out["bot"], ("石头", "剪刀", "布"))
            beats = {"石头": "剪刀", "剪刀": "布", "布": "石头"}
            expect = ("draw" if out["bot"] == choice
                      else "win" if beats[choice] == out["bot"] else "lose")
            self.assertEqual(out["result"], expect)

    def test_handle_fun_batch1(self):
        import features as f
        self.assertEqual(f.handle_fun_command("倒计时 2026-12-25")["kind"], "countdown")
        self.assertEqual(f.handle_fun_command("每日一句")["kind"], "daily_sentence")
        r = f.handle_fun_command("石头剪刀布 石头")
        self.assertEqual(r["kind"], "rps")
        self.assertEqual(r["user"], "石头")
        self.assertEqual(f.handle_fun_command("石头剪刀布")["kind"], "help")
        self.assertIsNone(f.handle_fun_command("你好"))


class TestBatch2IdiomRiddleHealth(unittest.TestCase):
    """持续开发第 2 批：成语接龙 / 猜谜 / 健康小贴士。"""

    def test_idiom_chain_real_idioms_only(self):
        import features as f
        # 词库里每个词都必须是 4 字真成语，且下一个以本词末字开头
        for word, nxt in f.IDIOM_DICT.items():
            self.assertEqual(len(word), 4, word)
            self.assertEqual(len(nxt), 4, nxt)
            self.assertEqual(nxt[0], word[-1], f"{word} -> {nxt}")
        r = f.idiom_chain_reply("一心一意")
        self.assertTrue(r["ok"])
        self.assertEqual(r["next"], "意气风发")
        self.assertFalse(f.idiom_chain_reply("然然可可")["ok"])
        self.assertFalse(f.idiom_chain_reply("不存在的成语")["ok"])

    def test_daily_riddle_same_day_and_answer_check(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.daily_riddle(d), f.daily_riddle(d))
        q, a = f.daily_riddle(d)
        self.assertIn((q, a), f.RIDDLES)
        r = f.handle_fun_command("猜谜")
        self.assertEqual(r["kind"], "riddle")
        ok = f.handle_fun_command(f"谜底 {a}")
        self.assertTrue(ok["correct"])
        wrong = f.handle_fun_command("谜底 肯定不对的答案")
        self.assertFalse(wrong["correct"])
        self.assertEqual(wrong["answer"], a)

    def test_health_tip_same_day(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.health_tip(d), f.health_tip(d))
        self.assertIn(f.health_tip(d), f.HEALTH_TIPS)
        self.assertEqual(f.handle_fun_command("健康小贴士")["kind"], "health_tip")
        self.assertEqual(f.handle_fun_command("成语接龙")["kind"], "idiom_chain")
        self.assertTrue(f.handle_fun_command("成语接龙 一心一意")["ok"])


class TestBatch3CheckinWordHistoryNews(unittest.TestCase):
    """持续开发第 3 批：学习打卡 / 每日单词 / 历史上的今天 / 新闻。"""

    def test_daily_word_same_day(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.daily_word(d), f.daily_word(d))
        self.assertIn(f.daily_word(d), f.DAILY_WORDS)

    def test_study_checkin_owner_only_and_streak(self):
        import features as f
        import datetime as dt
        import tempfile
        # 非主人一律拒绝，不透露任何打卡信息
        r = f.handle_fun_command("学习打卡", sender_role="other")
        self.assertEqual(r["kind"], "refused")
        with tempfile.TemporaryDirectory() as d:
            d1 = dt.date(2026, 12, 5)
            d2 = dt.date(2026, 12, 6)
            d3 = dt.date(2026, 12, 7)
            self.assertEqual(f.record_study_checkin(d, d1), (1, False))
            self.assertEqual(f.record_study_checkin(d, d1), (1, True))
            self.assertEqual(f.record_study_checkin(d, d2), (2, False))
            self.assertEqual(f.record_study_checkin(d, d3), (3, False))
            # 断一天再打，连续天数重算
            d5 = dt.date(2026, 12, 9)
            self.assertEqual(f.record_study_checkin(d, d5), (1, False))
            r = f.handle_fun_command("学习打卡", sender_role="owner",
                                     data_dir=d)
            self.assertEqual(r["kind"], "study_checkin")
            self.assertGreaterEqual(r["streak"], 1)

    def test_history_and_news_are_lookups(self):
        import features as f
        h = f.handle_fun_command("历史上的今天")
        self.assertEqual((h["kind"], h["type"]), ("lookup", "history_today"))
        n = f.handle_fun_command("新闻")
        self.assertEqual((n["kind"], n["type"]), ("lookup", "news"))
        w = f.handle_fun_command("每日单词")
        self.assertEqual(w["kind"], "daily_word")
        self.assertIn(w["word"], [x[0] for x in f.DAILY_WORDS])


class TestBatch4SongBirthdayClothing(unittest.TestCase):
    """持续开发第 4 批：歌单推荐 / 生日提醒 / 穿衣建议。"""

    def test_recommend_song(self):
        import features as f
        s = f.recommend_song()
        self.assertIn(s, f.SONG_LIST)
        self.assertEqual(f.recommend_song("不存在的心情"), None)
        self.assertIn(f.recommend_song("治愈")[2], ("治愈",))
        r = f.handle_fun_command("推荐歌")
        self.assertEqual(r["kind"], "song")
        self.assertEqual(f.handle_fun_command("推荐歌 不存在的心情")["kind"], "help")

    def test_birthdays_today_owner_only_and_no_file(self):
        import features as f
        import tempfile
        # 非主人拒绝；没文件时主人问到返回空，不编生日
        self.assertEqual(f.handle_fun_command("生日提醒", sender_role="other")["kind"], "refused")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(f.birthdays_today(d), [])
            import json, os
            with open(os.path.join(d, "birthdays.json"), "w", encoding="utf-8") as fh:
                json.dump({"姐姐": "12-07", "同学": "01-01"}, fh, ensure_ascii=False)
            import datetime as dt
            self.assertEqual(f.birthdays_today(d, dt.datetime(2026, 12, 7)), ["姐姐"])
            self.assertEqual(f.birthdays_today(d, dt.datetime(2026, 12, 8)), [])
            r = f.handle_fun_command("生日提醒", sender_role="owner", data_dir=d)
            self.assertEqual(r["kind"], "birthdays_today")

    def test_clothing_is_lookup(self):
        import features as f
        c = f.handle_fun_command("穿衣")
        self.assertEqual((c["kind"], c["type"], c["city"]),
                         ("lookup", "weather_clothing", "南宁"))


class TestBatch5Reminders(unittest.TestCase):
    """持续开发第 5 批：待办提醒落盘方案。"""

    def test_parse_reminder_time(self):
        import features as f
        import datetime as dt
        now = dt.datetime(2026, 12, 7, 9, 0, tzinfo=f.TZ)
        due, text = f.parse_reminder_time("30分钟后 喝水", now)
        self.assertEqual((due.hour, due.minute, text), (9, 30, "喝水"))
        due, text = f.parse_reminder_time("明天8点 背单词", now)
        self.assertEqual((due.day, due.hour, text), (8, 8, "背单词"))
        due, text = f.parse_reminder_time("2026-12-08 08:00 开会", now)
        self.assertEqual((due.day, due.hour, text), (8, 8, "开会"))
        # 8 点已过（现在 9 点），只写几点算明天 8 点
        due, text = f.parse_reminder_time("8点 吃饭", now)
        self.assertEqual((due.day, due.hour), (8, 8))
        # 已过的时间、过去的日期、超过 30 天、含糊说法一律不认
        self.assertIsNone(f.parse_reminder_time("2026-12-06 08:00 过去了", now))
        self.assertIsNone(f.parse_reminder_time("昨天8点 吃饭", now))
        self.assertIsNone(f.parse_reminder_time("2027-02-01 08:00 太远", now))
        self.assertIsNone(f.parse_reminder_time("一会儿 喝水", now))
        self.assertIsNone(f.parse_reminder_time("八点 喝水", now))
        self.assertIsNone(f.parse_reminder_time("2026-02-30 08:00 假日期", now))

    def test_reminder_add_list_due_cancel_owner_only(self):
        import features as f
        import datetime as dt
        import tempfile
        self.assertEqual(f.handle_fun_command("提醒我 明天8点 背单词",
                         sender_role="other")["kind"], "refused")
        self.assertEqual(f.handle_fun_command("我的提醒",
                         sender_role="other")["kind"], "refused")
        with tempfile.TemporaryDirectory() as d:
            now = dt.datetime(2026, 12, 7, 9, 0, tzinfo=f.TZ)
            r = f.add_reminder("明天8点 背单词", d, "owner", now)
            self.assertEqual(r["kind"], "reminder_added")
            self.assertEqual(r["text"], "背单词")
            # 未到点：due 里没有；列表里有
            self.assertEqual(f.due_reminders(d, now), {"due_now": [], "due_dnd": []})
            self.assertEqual(len(f.list_reminders(d)), 1)
            # 到点：白天进 due_now
            later = dt.datetime(2026, 12, 8, 8, 0, tzinfo=f.TZ)
            due = f.due_reminders(d, later)
            self.assertEqual(len(due["due_now"]), 1)
            self.assertEqual(due["due_now"][0]["text"], "背单词")
            # 没标记已发送前，下次还会再返回（发送失败可重试）
            self.assertEqual(len(f.due_reminders(d, later)["due_now"]), 1)
            self.assertEqual(f.mark_reminders_sent([due["due_now"][0]["id"]], d), 1)
            self.assertEqual(f.due_reminders(d, later), {"due_now": [], "due_dnd": []})
            # 取消：按内容、按序号、歧义
            f.add_reminder("明天9点 喝水", d, "owner", now)
            f.add_reminder("明天10点 喝水", d, "owner", now)
            self.assertEqual(f.cancel_reminder("喝水", d)["kind"], "ambiguous")
            self.assertEqual(f.cancel_reminder("1", d)["kind"], "reminder_cancelled")
            self.assertEqual(f.cancel_reminder("不存在的提醒", d)["kind"], "not_found")
            # 深夜到点进 due_dnd，不主动推
            f.add_reminder("明天0点半 夜里提醒", d, "owner", now)
            night = dt.datetime(2026, 12, 8, 0, 30, tzinfo=f.TZ)
            night_due = f.due_reminders(d, night)
            self.assertEqual(len(night_due["due_dnd"]), 1)
            self.assertEqual(night_due["due_now"], [])
            # 文件是 0600 且是合法 JSON
            import os, json
            p = os.path.join(d, "reminders.json")
            self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
            json.load(open(p, encoding="utf-8"))


class TestBatch6DailyWords40(unittest.TestCase):
    """持续开发第 6 批：每日单词库扩到 40 个。"""

    def test_word_list_at_least_30_real_words(self):
        import features as f
        self.assertGreaterEqual(len(f.DAILY_WORDS), 30)
        words = [w for w, _m, _e in f.DAILY_WORDS]
        self.assertEqual(len(words), len(set(words)))  # 无重复
        for word, meaning, example in f.DAILY_WORDS:
            self.assertTrue(word.isalpha() and word.islower(), word)
            self.assertTrue(meaning.strip(), word)
            # 每条例句都含该词本身，且不含需要查证的事实（数字、年份）
            self.assertIn(word, example.lower(), word)
            self.assertNotRegex(example, r"\d", word)
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.daily_word(d), f.daily_word(d))
        self.assertIn(f.daily_word(d), f.DAILY_WORDS)


class TestBatch7GuessTruthCoinOutfit(unittest.TestCase):
    """持续开发第 7 批：猜数字 / 真心话 / 抛硬币 / 穿搭颜色。"""

    def test_guess_number_same_sender_same_day(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertEqual(f.guess_number_answer("u1", d),
                         f.guess_number_answer("u1", d))
        self.assertTrue(1 <= f.guess_number_answer("u1", d) <= 100)
        ans = f.guess_number_answer("u1", d)
        self.assertEqual(f.guess_number(ans, "u1", d)["result"], "correct")
        self.assertEqual(f.guess_number(ans, "u1", d)["answer"], ans)
        # 猜错时不泄露答案，只说大了还是小了
        wrong = f.guess_number(ans - 1 if ans > 1 else ans + 1, "u1", d)
        self.assertIn(wrong["result"], ("higher", "lower"))
        self.assertIsNone(wrong["answer"])
        r = f.handle_fun_command("猜数字", sender_id="u1")
        self.assertEqual(r["kind"], "guess_number_start")
        r = f.handle_fun_command(f"猜 {ans}", sender_id="u1")
        self.assertEqual(r["result"], "correct")
        self.assertEqual(f.handle_fun_command("猜 0", sender_id="u1")["kind"], "help")
        self.assertEqual(f.handle_fun_command("猜 101", sender_id="u1")["kind"], "help")

    def test_truth_coin_outfit(self):
        import features as f
        import datetime as dt
        d = dt.datetime(2026, 12, 7, 9, 0)
        self.assertIn(f.truth_question(), f.TRUTH_QUESTIONS)
        self.assertIn(f.flip_coin(), ("正面", "反面"))
        self.assertEqual(f.outfit_color(d), f.outfit_color(d))
        self.assertIn(f.outfit_color(d), f.OUTFIT_COLORS)
        self.assertEqual(f.handle_fun_command("真心话")["kind"], "truth")
        self.assertEqual(f.handle_fun_command("抛硬币")["kind"], "coin")
        self.assertEqual(f.handle_fun_command("今日穿搭颜色")["kind"], "outfit_color")


class TestBatch8CountdownListPomodoroWater(unittest.TestCase):
    """持续开发第 8 批：倒数日列表 / 番茄钟 / 喝水提醒。"""

    def test_countdown_list_owner_only_and_no_file(self):
        import features as f
        import datetime as dt
        import tempfile
        self.assertEqual(f.handle_fun_command("倒数日", sender_role="other")["kind"], "refused")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(f.list_countdown_days(d), [])
            import json, os
            with open(os.path.join(d, "countdown_days.json"), "w", encoding="utf-8") as fh:
                json.dump({"期末考试": "2026-12-25", "元旦": "2027-01-01",
                           "坏日期": "2026-02-30"}, fh, ensure_ascii=False)
            items = f.list_countdown_days(d, dt.date(2026, 12, 7))
            self.assertEqual([(i["name"], i["days"]) for i in items],
                             [("期末考试", 18), ("元旦", 25)])
            r = f.handle_fun_command("倒数日", sender_role="owner", data_dir=d)
            self.assertEqual(r["kind"], "countdown_list")

    def test_pomodoro_is_method_only_and_water_reactive(self):
        import features as f
        r = f.handle_fun_command("番茄钟")
        self.assertEqual(r["kind"], "pomodoro")
        self.assertIn("25 分钟", r["text"])
        self.assertIn("没有后台计时", r["text"])
        w = f.handle_fun_command("喝水提醒")
        self.assertEqual(w["kind"], "water")
        self.assertIn(w["text"], f.WATER_LINES)


if __name__ == "__main__":
    unittest.main()
