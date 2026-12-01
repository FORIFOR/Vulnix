"""Fix proposals from the application's own code: the model's answer is untrusted and only accepted when it changes the
located file a little, compiles and keeps the route; nothing is ever applied to the original code here."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from aegis.local_validation import fixgen
from aegis.local_validation.control import load_environments

ORIGINAL = '''from fastapi import APIRouter, Depends
router = APIRouter()


@router.put("/users/update_role")
async def update_user_role(user, current_user=Depends(object)):
    db_user = update_user(user.username, user)
    return current_user
'''


class FixGen(unittest.TestCase):
    def test_locates_the_handler_by_method_and_path(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "apis").mkdir()
            Path(d, "apis", "roles.py").write_text(ORIGINAL)
            Path(d, "tests").mkdir()
            Path(d, "tests", "t.py").write_text(ORIGINAL)  # tests are never the handler
            f, line = fixgen.locate(Path(d), "PUT", "/users/update_role")
            self.assertEqual((f.name, line), ("roles.py", 5))
            self.assertIsNone(fixgen.locate(Path(d), "GET", "/users/update_role"))

    def test_untrusted_answers_are_checked(self):
        route = '@router.put("/users/update_role")'
        good = ORIGINAL.replace("    db_user =", "    if current_user.role != 'admin':\n        raise PermissionError()\n    db_user =")
        self.assertIsNotNone(fixgen.accept(ORIGINAL, f"```python\n{good}```", route))
        self.assertIsNone(fixgen.accept(ORIGINAL, "```python\ndef broken(:\n```", route))  # does not compile
        self.assertIsNone(fixgen.accept(ORIGINAL, f"```python\n{good.replace(route, '')}```", route))  # route removed
        self.assertIsNone(fixgen.accept(ORIGINAL, f"```python\n{ORIGINAL}```", route))  # nothing changed
        huge = ORIGINAL + "\n".join(f"x{i} = {i}" for i in range(200))
        self.assertIsNone(fixgen.accept(ORIGINAL, f"```python\n{huge}\n```", route))  # far too large a change
        self.assertIsNone(fixgen.accept(ORIGINAL, "no code at all", route))

    def test_names_the_code_does_not_define_are_caught(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "models.py").write_text("import enum\nclass UserRole(enum.Enum):\n    CHEF = 'Chef'\n    CUSTOMER = 'Customer'\n")
            members = fixgen.class_members(Path(d))
        self.assertEqual(fixgen.unknown_members("if r == models.UserRole.ADMIN: pass\nx = models.UserRole.CHEF.value\n", "", members), ["UserRole.ADMIN"])

    def test_context_lists_what_exists_before_generation(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "db").mkdir()
            Path(d, "db", "models.py").write_text("import enum\nclass Role(str, enum.Enum):\n    STAFF = 'Staff'\n    USER = 'User'\nclass Account:\n    id = 1\n")
            Path(d, "auth.py").write_text("def require_role(*roles):\n    pass\n")
            Path(d, "api.py").write_text("from db import models\nfrom auth import require_role\n" + ORIGINAL)
            ctx = "\n".join(fixgen.code_context(Path(d), Path(d, "api.py")))
        self.assertIn("(module models) class Role(str, enum.Enum): STAFF='Staff', USER='User'", ctx)
        self.assertIn("def require_role(*roles)", ctx)

    def test_dependency_types_come_from_how_the_project_declares_them(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "auth.py").write_text("async def get_current_user(token):\n    return lookup(token)\n")
            Path(d, "profile.py").write_text("from typing import Annotated\nfrom fastapi import Depends\nfrom auth import get_current_user\n"
                                             "async def me(current_user: Annotated[User, Depends(get_current_user)]):\n    return current_user\n"
                                             "def other(user: User = Depends(get_current_user)):\n    return user\n")
            types = fixgen.dependency_types(Path(d))
            self.assertEqual(types, {"get_current_user": {"User"}})
            ctx = "\n".join(fixgen.code_context(Path(d), Path(d, "profile.py")))
        self.assertIn("Depends(get_current_user) gives User", ctx)
        bad = "def h(order_id, current_user: dict = Depends(get_current_user)):\n    return current_user['id']\n"
        self.assertEqual(fixgen.wrong_dependency_types(bad, "", types), ["Depends(get_current_user) declared as dict; the project declares it as User"])
        good = "def h(order_id, current_user: Annotated[User, Depends(get_current_user)]):\n    return current_user.id\n"
        self.assertEqual(fixgen.wrong_dependency_types(good, "", types), [])
        self.assertEqual(fixgen.wrong_dependency_types("def h(u=Depends(get_current_user)):\n    return u\n", "", types), [])  # untyped: no claim

    def test_names_nothing_defines_are_caught(self):
        original = "from fastapi import Depends\nfrom auth import get_current_user\ndef h(x, u=Depends(get_current_user)):\n    return x\n"
        fixed = "from fastapi import Depends\nfrom auth import get_current_user\ndef h(x, u: User = Depends(get_current_user)):\n    if u.id != x:\n        raise HTTPException(403)\n    return [y for y in range(x)]\n"
        self.assertEqual(fixgen.undefined_names(fixed, original), ["HTTPException", "User"])
        self.assertEqual(fixgen.undefined_names(original, original), [])
        self.assertEqual(fixgen.undefined_names("from m import *\nprint(Anything)\n", ""), [])  # star import: no claim

    def test_the_privileged_account_the_test_keeps_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "init.py").write_text("create(User(username='boss', password='pw', role=UserRole.EMPLOYEE))\n")
            note = fixgen.privileged_note(Path(d), {"expect": {"subject": "deny", "admin": "allow"}})
            self.assertIn("'boss' with role UserRole.EMPLOYEE", note)
            self.assertNotIn("pw", note.replace("password", ""))
            self.assertEqual(fixgen.privileged_note(Path(d), {"expect": {"subject": "deny"}}), "")

    def test_a_proven_fix_is_kept_not_regenerated(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "roles.py").write_text(ORIGINAL)
            result = {"results": [{"id": "role", "verdict": "exploited", "method": "PUT", "path": "/users/update_role"}]}
            asked = []
            orig, fixgen.ask = fixgen.ask, lambda *a, **k: asked.append(a) or ""
            try:
                diff, record = fixgen.propose(Path(d), result, {"checks": []}, "u@h", log=lambda m: None, keep={"role": "roles.py"})
            finally:
                fixgen.ask = orig
        self.assertEqual((diff, asked, record[0]["status"]), ("", [], "kept"))

    def test_each_finding_gets_its_own_patch_from_the_original_code(self):
        two = ORIGINAL + '\n\n@router.put("/users/other")\nasync def other(user, current_user=Depends(object)):\n    return user\n'
        with tempfile.TemporaryDirectory() as d:
            Path(d, "roles.py").write_text(two)
            result = {"results": [{"id": "a", "kind": "object_ownership", "verdict": "exploited", "method": "PUT", "path": "/users/update_role"},
                                  {"id": "b", "kind": "object_ownership", "verdict": "exploited", "method": "PUT", "path": "/users/other"}]}
            answers = iter([two.replace("    db_user =", "    check(current_user)\n    db_user ="),
                            two.replace("    return user\n", "    check(current_user)\n    return user\n")])
            orig, fixgen.ask = fixgen.ask, lambda *a, **k: "```python\n" + next(answers) + "```"
            orig_u, fixgen.undefined_names = fixgen.undefined_names, lambda *a: []
            try:
                patches, record = fixgen.propose_each(Path(d), result, {"checks": []}, "u@h", log=lambda m: None)
            finally:
                fixgen.ask, fixgen.undefined_names = orig, orig_u
            self.assertEqual(sorted(patches), ["a", "b"])
            self.assertNotIn("return user\n+", patches["a"])  # a's patch holds only a's change
            for pid in ("a", "b"):  # each applies to the untouched original on its own
                self.assertIsNotNone(fixgen.combine(Path(d), {pid: patches[pid]})[0])
            both, conflicts = fixgen.combine(Path(d), patches)
            self.assertEqual(conflicts, [])
            self.assertEqual(both.count("+    check(current_user)"), 2)
            clash = patches["a"].replace("check(current_user)", "deny(current_user)")
            _, conflicts = fixgen.combine(Path(d), {"a": patches["a"], "a2": clash})
            self.assertEqual(conflicts, ["a2"])  # a second change to the same lines is reported, never forced
            self.assertEqual(Path(d, "roles.py").read_text(), two)  # the original is never written
            self.assertTrue(record[0]["prompt_version"])
            st = record[0]["stages"]  # each stage's outcome is kept, so a failure can be traced to its stage
            self.assertTrue(st["locate"]["ok"] and st["understand"]["handler_only"] and st["static"]["ok"])
            self.assertTrue(st["generate"]["attempts"][0]["static_ok"])

    def test_handlers_named_by_an_openapi_operation_id_are_located(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "api_views").mkdir()
            Path(d, "api_views", "users.py").write_text("import x\n\n\ndef get_all_users():\n    return []\n\n\ndef debug():\n    return 1\n")
            Path(d, "specs").mkdir()
            Path(d, "specs", "openapi3.yml").write_text("openapi: 3.0.0\npaths:\n  /users/v1/_debug:\n    get:\n      operationId: api_views.users.debug\n"
                                                         "  /users/v1:\n    get:\n      operationId: api_views.users.get_all_users\n")
            f, line = fixgen.locate(Path(d), "GET", "/users/v1/_debug")
            self.assertEqual((f.name, line), ("users.py", 8))
            self.assertIsNone(fixgen.locate(Path(d), "POST", "/users/v1"))

    def test_only_the_handler_is_regenerated_and_spliced_back(self):
        original = "from fastapi import Depends\nimport os\n\n\n@router.get('/a')\ndef a(x):\n    return x\n\n\n@router.get('/b')\ndef b(y):\n    return y\n"
        span = fixgen.handler_span(original, 5)
        self.assertEqual(span, (5, 7, "a"))
        self.assertIn("def a(x):", fixgen.handler_source(original, span))
        self.assertNotIn("def b", fixgen.handler_source(original, span))
        answer = "```python\nfrom fastapi import HTTPException\n\n@router.get('/a')\ndef a(x):\n    if not x:\n        raise HTTPException(404)\n    return x\n```"
        fixed = fixgen.splice(original, answer, span)
        self.assertIn("from fastapi import HTTPException", fixed)
        self.assertIn("raise HTTPException(404)", fixed)
        self.assertIn("def b(y):\n    return y", fixed)  # the rest of the file untouched
        self.assertIsNone(fixgen.splice(original, "```python\ndef other():\n    pass\n```", span))  # not the same function

    def test_what_an_injected_dependency_returns_is_read_from_the_code(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "checker.py").write_text("class Checker:\n    def __init__(self, roles):\n        self.roles = roles\n"
                                             "    def __call__(self, user: User = Depends(get_user)):\n        if user.role not in self.roles:\n"
                                             "            raise HTTPException(403)\n        return True\n"
                                             "def get_user(token) -> User:\n    return lookup(token)\n"
                                             "def current(token):\n    u = lookup(token)\n    return u\n")
            ret = fixgen.dependency_returns(Path(d))
        self.assertEqual(ret["Checker"], "bool")
        self.assertEqual(ret["get_user"], "User")
        self.assertNotIn("current", ret)  # not known from the code: no claim
        bad = "def h(order_id, auth=Depends(Checker([1]))):\n    return auth.id\n"
        self.assertEqual(fixgen.misused_dependencies(bad, "", ret), ["auth comes from Depends(Checker(...)), which returns a bool, not an object: auth.id fails"])
        self.assertEqual(fixgen.misused_dependencies("def h(auth=Depends(Checker([1]))):\n    return auth\n", "", ret), [])
        self.assertEqual(fixgen.misused_dependencies("def h(u=Depends(get_user)):\n    return u.id\n", "", ret), [])

    def test_a_request_that_only_succeeded_is_never_sent_for_a_fix(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "roles.py").write_text(ORIGINAL)
            result = {"results": [{"id": "s", "kind": "object_ownership", "verdict": "succeeded", "method": "PUT", "path": "/users/update_role"}]}
            asked = []
            orig, fixgen.ask = fixgen.ask, lambda *a, **k: asked.append(a) or ""
            try:
                patches, record = fixgen.propose_each(Path(d), result, {"checks": []}, "u@h", log=lambda m: None)
            finally:
                fixgen.ask = orig
        self.assertEqual((patches, asked), ({}, []))  # no code is changed on a status code alone
        self.assertEqual(record[0]["status"], "needs evidence")

    def test_status_tuples_are_rejected_where_the_framework_ignores_them(self):
        route = '@router.put("/users/update_role")'
        tuple_fix = ORIGINAL.replace("    db_user =", "    if user.username != current_user.username:\n        return {'error': 'Forbidden'}, 403\n    db_user =")
        self.assertIsNone(fixgen.accept(ORIGINAL, f"```python\n{tuple_fix}```", route))  # FastAPI answers 200 with a list
        flask = ORIGINAL.replace("from fastapi import APIRouter, Depends", "from flask import Blueprint")
        self.assertIsNotNone(fixgen.accept(flask, "```python\n" + tuple_fix.replace("from fastapi import APIRouter, Depends", "from flask import Blueprint") + "```", route))

    def test_runtime_evidence_for_the_next_attempt(self):
        log = ("INFO ok\nTraceback (most recent call last):\n  File \"/x/site-packages/fastapi/routing.py\", line 1, in run\n"
               "  File \"/root/app/apis/orders/get.py\", line 20, in get_order\n    if order.user_id != auth.id:\n"
               "AttributeError: 'bool' object has no attribute 'id'\nINFO next\n")
        tb = fixgen.tracebacks(log, "apis/orders/get.py")
        self.assertIn("AttributeError: 'bool' object has no attribute 'id'", tb)
        self.assertFalse(any("site-packages" in ln for ln in tb))
        text = fixgen.feedback_for({"failed": ["正規の操作を維持: 本人：失敗（応答 500）"]}, log, "apis/orders/get.py", "-a\n+b")
        self.assertIn("応答 500", text)
        self.assertIn("```diff", text)

    def test_the_prompt_describes_the_measurement_not_the_app(self):
        f = {"id": "account.privilege.users.update_role", "kind": "privilege_escalation", "method": "PUT", "path": "/users/update_role",
             "roles": {"subject": {"expect": "deny", "verdict": "exploited"}}}
        text = fixgen.describe(f, {"body": {"username": "x", "role": "Employee"}})
        self.assertIn("raised its own privilege", text)
        self.assertIn("role, username", text)
        rules = fixgen.prompt("a.py", "x = 1\n", 1, text)
        self.assertIn("refusing everyone is not a fix", rules)
        self.assertIn("neither the record the request names nor the caller's own record", rules)  # the outcome, not a status code
        self.assertNotIn("403", rules)


class FixedCopyRegistry(unittest.TestCase):
    BASE = {"org": "default", "id": "app", "title": "t", "vm": "vm-a", "workdir": "~/vx", "plan": "~/p.json", "source": "~/s",
            "source_prefix": "app/", "seed": "~/seed.json", "tokens": "~/t.env", "prepare": ""}

    def _load(self, entries):
        d = tempfile.mkdtemp()
        p = Path(d, "envs.json")
        p.write_text(json.dumps(entries))
        os.chmod(p, 0o600)
        return load_environments(p)

    def test_a_fixed_copy_names_its_original_code_and_patch(self):
        envs = self._load([self.BASE, {**self.BASE, "id": "app-fix", "base_source": "~/s", "patch": "~/fix/fix.patch"}])
        self.assertEqual(envs["default"]["app-fix"]["base_source"], "~/s")
        for bad in ({**self.BASE, "id": "x", "base_source": "~/s"}, {**self.BASE, "id": "x", "base_source": "~/s; rm", "patch": "~/p"},
                    {**self.BASE, "id": "x", "other": 1}):
            with self.assertRaises(ValueError):
                self._load([bad])

    def test_a_fixed_copy_resets_its_own_slot_never_the_original(self):
        from aegis.local_validation.envbuild import fix_entry
        orig = {**self.BASE, "id": "dvra", "plan": "~/slots/dvra/dyn/plan.json", "source": "~/slots/dvra/app/app",
                "seed": "~/slots/dvra/dyn/seed.json", "tokens": "~/slots/dvra/dyn/tokens.env",
                "prepare": "python3 -m aegis.local_validation.vmprep prepare --slot dvra"}
        e = fix_entry(orig, "dvra", "/tmp/fix.patch")
        self.assertEqual(e["prepare"], "python3 -m aegis.local_validation.vmprep prepare --slot dvra-fix")
        self.assertEqual((e["id"], e["plan"], e["base_source"]), ("dvra-fix", "~/slots/dvra-fix/dyn/plan.json", "~/slots/dvra/app/app"))
        self.assertNotIn("/slots/dvra/", " ".join(str(e[k]) for k in ("plan", "source", "seed", "tokens", "prepare")))
        # an entry that would reset the original instead is never loaded; the others still are
        self.assertEqual(sorted(self._load([orig, {**e, "prepare": orig["prepare"]}])["default"]), ["dvra"])
        self.assertIn("dvra-fix", self._load([e])["default"])
        with self.assertRaises(ValueError):  # a prepare command that does not name the slot cannot be retargeted safely
            fix_entry({**orig, "prepare": "make reset"}, "dvra", "/tmp/fix.patch")


if __name__ == "__main__":
    unittest.main()
