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

    def test_the_prompt_describes_the_measurement_not_the_app(self):
        f = {"id": "account.privilege.users.update_role", "kind": "privilege_escalation", "method": "PUT", "path": "/users/update_role",
             "roles": {"subject": {"expect": "deny", "verdict": "exploited"}}}
        text = fixgen.describe(f, {"body": {"username": "x", "role": "Employee"}})
        self.assertIn("raised its own privilege", text)
        self.assertIn("role, username", text)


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


if __name__ == "__main__":
    unittest.main()
