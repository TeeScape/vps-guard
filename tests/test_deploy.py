"""deploy_app / deploy_rollback end to end, against fake ssh/systemctl/nginx/curl/ss/certbot
that act on a scratch "server root". Nothing touches a real server.

Run: python3 tests/test_deploy.py
"""
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FAKEBIN = os.path.join(HERE, "fakebin")
SERVER = os.path.join(HERE, "..", "mcp", "vps-guard-server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("vgs", SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="vg-deploy-"))  # macOS /var -> /private/var
        self.root = os.path.join(self.tmp, "server")
        self.proj = os.path.join(self.tmp, "proj")
        for d in ("home/deploy", "var/www", "etc/systemd/system", "etc/nginx/sites-available",
                  "etc/nginx/sites-enabled", "etc/letsencrypt/live", "var/backups/vps-guard", "state"):
            os.makedirs(os.path.join(self.root, d))
        os.makedirs(os.path.join(self.proj, "backend"))
        self.write("backend/main.py", "print('v1')\n")
        self.write("backend/requirements.txt", "")
        self.write(".env", "SECRET_TOKEN=s3cr3t-value\n")
        cfg = {"host": "fakehost", "user": "root", "identity": "/nonexistent", "port_range": [8000, 8999],
               "health_timeout": 2, "certbot_email": "ops@example.invalid",
               "paths": {k: os.path.join(self.root, v) for k, v in {
                   "apps_root": "home/deploy", "www_root": "var/www", "systemd_dir": "etc/systemd/system",
                   "nginx_available": "etc/nginx/sites-available", "nginx_enabled": "etc/nginx/sites-enabled",
                   "letsencrypt_live": "etc/letsencrypt/live", "backups": "var/backups/vps-guard"}.items()}}
        self.cfg_path = os.path.join(self.tmp, "config.json")
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        self.old_env = dict(os.environ)
        os.environ["VPS_GUARD_CONFIG"] = self.cfg_path
        os.environ["FAKE_ROOT"] = self.root
        os.environ["PATH"] = FAKEBIN + os.pathsep + os.environ["PATH"]
        self.srv = load_server()
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "domain": "myapp.example.com",
                       "port": 8400, "start": "uvicorn main:app --host 127.0.0.1 --port {port}",
                       "env_file": ".env"})
        # another site already on the box, to prove it is not disturbed
        self.write_server("etc/nginx/sites-available/other.example.com",
                          "server {\n    server_name other.example.com;\n}\n")
        os.symlink(os.path.join(self.root, "etc/nginx/sites-available/other.example.com"),
                   os.path.join(self.root, "etc/nginx/sites-enabled/other.example.com"))

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def write(self, rel, text):
        p = os.path.join(self.proj, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def write_server(self, rel, text):
        p = os.path.join(self.root, rel)
        with open(p, "w") as f:
            f.write(text)

    def read_server(self, rel):
        with open(os.path.join(self.root, rel)) as f:
            return f.read()

    def manifest(self, m):
        with open(os.path.join(self.proj, "deploy.json"), "w") as f:
            json.dump(m, f)

    def call(self, name, **args):
        args.setdefault("project_dir", self.proj)
        try:
            return self.srv.HANDLERS[name](args)
        except Exception as e:  # the protocol layer turns these into isError results
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}

    def text(self, res):
        return res["content"][0]["text"]

    # tests
    def test_plan_changes_nothing(self):
        def tree():  # the fakes' own call log is not server state
            return sorted((d, sorted(sd), sorted(f for f in fs if f != "calls.log")) for d, sd, fs in os.walk(self.root))
        before = tree()
        res = self.call("deploy_app")
        self.assertFalse(res.get("isError"), self.text(res))
        t = self.text(res)
        self.assertIn("install myapp.service", t)
        self.assertIn("certbot --nginx", t)
        self.assertIn("mode=test", t)
        self.assertEqual(tree(), before)

    def test_first_deploy_python(self):
        res = self.call("deploy_app", mode="apply")
        t = self.text(res)
        self.assertFalse(res.get("isError"), t)
        self.assertTrue(res["structuredContent"]["clean"], t)
        app = "home/deploy/myapp/backend"
        self.assertEqual(self.read_server(app + "/main.py"), "print('v1')\n")
        env = os.path.join(self.root, app, ".env")
        self.assertEqual(self.read_server(app + "/.env"), "SECRET_TOKEN=s3cr3t-value\n")
        self.assertEqual(stat.S_IMODE(os.stat(env).st_mode), 0o600)
        self.assertNotIn("s3cr3t", t)
        self.assertFalse(os.path.exists(os.path.join(self.root, app, "deploy.json")))
        unit = self.read_server("etc/systemd/system/myapp.service")
        self.assertIn("ExecStart=%s/home/deploy/myapp/.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8400"
                      % self.root, unit)
        self.assertEqual(self.read_server("state/myapp.service"), "active\n")
        site = self.read_server("etc/nginx/sites-available/myapp.example.com")
        self.assertIn("proxy_pass http://127.0.0.1:8400;", site)
        self.assertTrue(os.path.islink(os.path.join(self.root, "etc/nginx/sites-enabled/myapp.example.com")))
        calls = self.read_server("state/calls.log")
        self.assertIn("certbot --nginx -d myapp.example.com", calls)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "home/deploy/myapp/.venv")))

    def test_redeploy_keeps_backup_and_auto_nginx_is_not_rewritten(self):
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        self.write_server("etc/nginx/sites-available/myapp.example.com",
                          "# edited on the server, certbot added TLS\nserver { server_name myapp.example.com; }\n")
        self.write("backend/main.py", "print('v2')\n")
        plan = self.text(self.call("deploy_app"))
        self.assertIn("main.py", plan)
        self.assertIn("nginx: keep", plan)
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertEqual(self.read_server("home/deploy/myapp/backend/main.py"), "print('v2')\n")
        self.assertIn("edited on the server", self.read_server("etc/nginx/sites-available/myapp.example.com"))
        bdir = res["structuredContent"]["backup"]
        with open(os.path.join(bdir, "code", "main.py")) as f:
            self.assertEqual(f.read(), "print('v1')\n")

    def test_failed_start_rolls_back_code_and_unit(self):
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        self.write("backend/main.py", "print('v2 broken')\n")
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "domain": "myapp.example.com",
                       "port": 8400, "start": "uvicorn main:app --port {port} --FAILSTART", "boot_timeout": 3})
        res = self.call("deploy_app", mode="apply")
        t = self.text(res)
        self.assertTrue(res.get("isError"))
        self.assertIn("rolled back", t)
        self.assertIn("fake journal line", t)
        self.assertEqual(self.read_server("home/deploy/myapp/backend/main.py"), "print('v1')\n")
        self.assertNotIn("FAILSTART", self.read_server("etc/systemd/system/myapp.service"))
        self.assertEqual(self.read_server("state/myapp.service"), "active\n")

    def test_failed_first_start_removes_new_unit(self):
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400,
                       "start": "uvicorn main:app --FAILSTART", "boot_timeout": 2, "tls": False})
        res = self.call("deploy_app", mode="apply")
        self.assertTrue(res.get("isError"))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/systemd/system/myapp.service")))

    def test_port_held_by_someone_else_blocks(self):
        self.write_server("state/port-8400", "node")
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertIn("port 8400 is already used by", self.text(res))
        res = self.call("deploy_app", mode="apply")
        self.assertTrue(res.get("isError"))
        self.assertIn("refusing to deploy", self.text(res))
        self.assertFalse(os.path.exists(os.path.join(self.root, "home/deploy/myapp")))

    def test_nginx_file_that_drops_certbot_is_refused(self):
        self.write_server("etc/nginx/sites-available/myapp.example.com",
                          "server { listen 443 ssl; # managed by Certbot\n server_name myapp.example.com; }\n")
        self.write("deploy/site.nginx", "server { listen 80; server_name myapp.example.com; }\n")
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "domain": "myapp.example.com",
                       "port": 8400, "start": "uvicorn main:app --port {port}", "nginx": "deploy/site.nginx"})
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertIn("drop HTTPS", self.text(res))

    def test_nginx_that_breaks_another_site_is_rolled_back(self):
        self.write("deploy/site.nginx",
                   "server {\n    listen 80;\n    server_name myapp.example.com; # BREAKS:other.example.com\n}\n")
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "domain": "myapp.example.com",
                       "port": 8400, "start": "uvicorn main:app --port {port}", "nginx": "deploy/site.nginx",
                       "tls": False})
        res = self.call("deploy_app", mode="apply")
        t = self.text(res)
        self.assertIn("NGINX NOT APPLIED", t)
        self.assertFalse(res["structuredContent"]["clean"])
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/nginx/sites-available/myapp.example.com")))
        self.assertFalse(os.path.lexists(os.path.join(self.root, "etc/nginx/sites-enabled/myapp.example.com")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "state/down-other.example.com")))

    def test_static_site(self):
        os.makedirs(os.path.join(self.proj, "dist"))
        self.write("dist/index.html", "<h1>hi</h1>")
        self.manifest({"name": "site", "kind": "static", "source": "dist", "domain": "static.example.com",
                       "spa": True})
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertEqual(self.read_server("var/www/static.example.com/index.html"), "<h1>hi</h1>")
        self.assertIn("try_files $uri $uri/ /index.html;",
                      self.read_server("etc/nginx/sites-available/static.example.com"))

    def test_rollback_tool(self):
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        self.write("backend/main.py", "print('v2')\n")
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        t = self.text(self.call("deploy_rollback"))
        self.assertIn("mode=test", t)
        self.assertEqual(self.read_server("home/deploy/myapp/backend/main.py"), "print('v2')\n")
        res = self.call("deploy_rollback", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertEqual(self.read_server("home/deploy/myapp/backend/main.py"), "print('v1')\n")
        self.assertTrue(self.call("deploy_rollback", backup="/etc/passwd").get("isError"))

    def test_manifest_validation(self):
        bad = [
            {"name": "My App"},
            {"name": "x1", "kind": "python", "port": 8400, "start": "a", "remote_dir": "/etc"},
            {"name": "x1", "kind": "python", "port": 8400, "start": "a", "source": "../"},
            {"name": "x1", "kind": "python", "port": 80, "start": "a"},
            {"name": "x1", "kind": "php"},
            {"name": "x1", "kind": "python", "port": 8400, "start": "a", "domain": "Bad Domain"},
            {"name": "x1", "kind": "python", "port": 8400, "start": "a", "health_path": "/$(id)"},
            {"name": "x1", "kind": "python", "port": 8400, "start": "a", "service": {"user": "root;rm"}},
        ]
        for m in bad:
            self.manifest(m)
            res = self.call("deploy_app")
            self.assertTrue(res.get("isError"), m)

    def test_existing_tools_still_work(self):
        res = self.srv.HANDLERS["site_status"]({"include_certs": False})
        self.assertIn("1 sites, 1 answering", self.text(res))
        self.assertIn("other.example.com", self.text(res))


    def test_health_path_injection_rejected(self):
        for hp in ["/x;id", "/x|id", "/$(id)", "/x&y z", "/a\nb", "health"]:
            self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400,
                           "start": "uvicorn main:app --port {port}", "health_path": hp})
            self.assertTrue(self.call("deploy_app").get("isError"), hp)

    def test_remote_dir_must_be_the_apps_own(self):
        for d in ["/var/www/.", "%s/var/www/." % "ROOT", "ROOT/var/www/other.example.com", "ROOT/home/deploy/x/../y"]:
            self.manifest({"name": "myapp", "kind": "static", "source": "backend", "domain": "myapp.example.com",
                           "remote_dir": d.replace("ROOT", self.root)})
            self.assertTrue(self.call("deploy_app").get("isError"), d)

    def test_symlinked_files_outside_project_rejected(self):
        outside = os.path.join(self.tmp, "secret.txt")
        with open(outside, "w") as f:
            f.write("TOP SECRET")
        os.symlink(outside, os.path.join(self.proj, "site.nginx"))
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "domain": "myapp.example.com",
                       "port": 8400, "start": "uvicorn main:app --port {port}", "nginx": "site.nginx"})
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertNotIn("TOP SECRET", self.text(res))

    def test_custom_env_file_inside_source_is_not_shipped(self):
        self.write("backend/secrets.env", "API_KEY=abcdef123456\n")
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400, "tls": False,
                       "start": "uvicorn main:app --port {port}", "env_file": "backend/secrets.env"})
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertFalse(os.path.exists(os.path.join(self.root, "home/deploy/myapp/backend/secrets.env")))
        self.assertEqual(self.read_server("home/deploy/myapp/backend/.env"), "API_KEY=abcdef123456\n")

    def test_planted_env_tmp_symlink_is_not_followed(self):
        victim = os.path.join(self.root, "var/www/victim.conf")
        with open(victim, "w") as f:
            f.write("victim data\n")
        os.makedirs(os.path.join(self.root, "home/deploy/myapp/backend"))
        os.symlink(victim, os.path.join(self.root, "home/deploy/myapp/backend/.env.tmp"))
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        with open(victim) as f:
            self.assertEqual(f.read(), "victim data\n")

    def test_rollback_refuses_other_destination(self):
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400,
                       "remote_dir": os.path.join(self.root, "home/deploy/myapp/api"),
                       "start": "uvicorn main:app --port {port}"})
        res = self.call("deploy_rollback")
        self.assertTrue(res.get("isError"))
        self.assertIn("refusing to restore", self.text(res))

    def test_neighbour_answering_on_port_is_not_accepted(self):
        # the old instance of a *different* unit answers on the port; ours never comes up
        self.write_server("state/port-8400", "stranger")
        self.write_server("state/stranger", "active")
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertIn("already used by", self.text(res))

    def test_journal_is_redacted(self):
        self.write(".env", "SECRET_TOKEN=s3cr3t-value\n")
        fake = os.path.join(self.tmp, "bin")
        os.makedirs(fake)
        with open(os.path.join(fake, "journalctl"), "w") as f:
            f.write("#!/usr/bin/env bash\necho 'boot failed, token=s3cr3t-value'\n")
        os.chmod(os.path.join(fake, "journalctl"), 0o755)
        os.environ["PATH"] = fake + os.pathsep + os.environ["PATH"]
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400, "tls": False,
                       "start": "uvicorn main:app --FAILSTART", "boot_timeout": 2, "env_file": ".env"})
        t = self.text(self.call("deploy_app", mode="apply"))
        self.assertIn("token=***", t)
        self.assertNotIn("s3cr3t-value", t)

    def test_glob_chars_in_env_name_still_excluded(self):
        self.write("backend/secrets[prod].env", "API_KEY=abcdef123456\n")
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400, "tls": False,
                       "start": "uvicorn main:app --port {port}", "env_file": "backend/secrets[prod].env"})
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertFalse(os.path.exists(os.path.join(self.root, "home/deploy/myapp/backend/secrets[prod].env")))

    def test_root_service_user_rejected(self):
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400,
                       "start": "uvicorn main:app --port {port}", "service": {"user": "root"}})
        self.assertTrue(self.call("deploy_app").get("isError"))

    def test_failed_first_deploy_removes_its_folder(self):
        self.manifest({"name": "myapp", "kind": "python", "source": "backend", "port": 8400,
                       "start": "uvicorn main:app --FAILSTART", "boot_timeout": 2, "tls": False})
        res = self.call("deploy_app", mode="apply")
        self.assertTrue(res.get("isError"))
        self.assertTrue(res["structuredContent"]["rolled_back"], self.text(res))
        self.assertFalse(os.path.exists(os.path.join(self.root, "home/deploy/myapp/backend")))

    def test_hand_tuned_unit_is_not_overwritten(self):
        self.write_server("etc/systemd/system/myapp.service",
                          "[Service]\nExecStart=/x --port 8400\n# single worker on purpose\n")
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertIn("not written by vps-guard", self.text(res))
        m = {"name": "myapp", "kind": "python", "source": "backend", "port": 8400, "tls": False,
             "start": "uvicorn main:app --port {port}", "unit": "keep"}
        self.manifest(m)
        self.write_server("state/myapp.service", "active")
        res = self.call("deploy_app", mode="apply")
        self.assertFalse(res.get("isError"), self.text(res))
        self.assertIn("single worker on purpose", self.read_server("etc/systemd/system/myapp.service"))

    def test_mass_delete_needs_opt_in(self):
        self.assertFalse(self.call("deploy_app", mode="apply").get("isError"))
        for i in range(12):
            with open(os.path.join(self.root, "home/deploy/myapp/backend/old%d.py" % i), "w") as f:
                f.write("x")
        res = self.call("deploy_app")
        self.assertTrue(res.get("isError"))
        self.assertIn("would delete 12 file(s)", self.text(res))
        m = json.load(open(os.path.join(self.proj, "deploy.json")))
        m["allow_mass_delete"] = True
        self.manifest(m)
        self.assertFalse(self.call("deploy_app").get("isError"))

if __name__ == "__main__":
    unittest.main(verbosity=2)
