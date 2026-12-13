"""Tests for v1.2.0 crawler, password lab, extra crypto and cloud audit.

All tests are local: the crawler is driven by an injected mock fetcher and
no network, cloud account or real credential is ever touched.
"""
from __future__ import annotations

import json
import random
import unittest

from djn_phantom import cloud_audit, crawler, crypto_extra, password_lab


# --------------------------------------------------------------------------
# Crawler
# --------------------------------------------------------------------------

PAGES = {
    "http://target.test/": (200, """<html><head><title>Home</title>
        <script src="/static/app.js"></script>
        <script>fetch('/api/users?id=1'); const u = "/api/admin/panel";</script>
        </head><body>
        <a href="/login?next=/dash">Login</a>
        <a href="/items?id=5">Items</a>
        <a href="https://elsewhere.example/x">External</a>
        <a href="mailto:a@b.c">Mail</a>
        <form action="/search" method="post">
          <input name="q" type="text">
          <input name="password" type="password" value="hunter2">
        </form></body></html>"""),
    "http://target.test/login?next=/dash": (200, "<html><title>Login</title>"
        "<a href='/dash'>Dash</a></html>"),
    "http://target.test/items?id=5": (200, "<html><title>Items</title></html>"),
    "http://target.test/dash": (401, "<html><title>Denied</title></html>"),
    "http://target.test/static/app.js": (200,
        "axios.get('/api/v2/orders'); fetch(\"http://target.test/api/me\");"),
}
AUTH_PAGES = dict(PAGES)
AUTH_PAGES["http://target.test/dash"] = (200, "<html><title>Dash</title>"
    "<a href='/admin'>Admin</a></html>")
AUTH_PAGES["http://target.test/admin"] = (200, "<html><title>Admin</title></html>")


def mock_fetcher(calls=None):
    def fetch(url, headers):
        if calls is not None:
            calls.append((url, dict(headers)))
        table = AUTH_PAGES if headers.get("Authorization") else PAGES
        status, body = table.get(url, (404, "<html>missing</html>"))
        content_type = ("application/javascript" if url.endswith(".js")
                        else "text/html")
        return {"status": status, "headers": {"Content-Type": content_type},
                "body": body, "url": url}
    return fetch


class CrawlerTests(unittest.TestCase):
    def test_refuses_without_confirmation(self):
        with self.assertRaises(ValueError):
            crawler.crawl("http://target.test/", fetcher=mock_fetcher())

    def test_metadata_hosts_blocked(self):
        for url in ("http://169.254.169.254/latest/meta-data/",
                    "http://metadata.google.internal/computeMetadata/v1/"):
            with self.assertRaises(ValueError):
                crawler.crawl(url, confirm=True, fetcher=mock_fetcher())

    def test_crawl_extracts_surface_same_origin_only(self):
        result = crawler.crawl("http://target.test/", confirm=True,
                               max_depth=2, fetcher=mock_fetcher())
        urls = {page["url"] for page in result["pages"]}
        self.assertIn("http://target.test/", urls)
        self.assertIn("http://target.test/dash", urls)
        self.assertTrue(all(u.startswith("http://target.test") for u in urls))
        self.assertEqual(result["external_links"],
                         ["https://elsewhere.example/x"])
        self.assertIn("http://target.test/static/app.js", result["scripts"])
        endpoints = result["js_endpoints"]
        self.assertTrue(any("/api/users" in e for e in endpoints))
        self.assertTrue(any("/api/v2/orders" in e for e in endpoints))
        self.assertTrue(any("/api/me" in e for e in endpoints))
        self.assertIn("id", result["parameter_names"])
        self.assertIn("next", result["parameter_names"])
        self.assertIn("q", result["parameter_names"])
        form = result["forms"][0]
        self.assertEqual(form["method"], "POST")
        self.assertEqual(form["action"], "http://target.test/search")
        password_field = [i for i in form["inputs"]
                          if i["name"] == "password"][0]
        self.assertEqual(password_field["value"], "")  # never recorded
        self.assertEqual(result["summary"]["pages"], len(result["pages"]))

    def test_max_pages_and_depth_respected(self):
        result = crawler.crawl("http://target.test/", confirm=True,
                               max_depth=0, max_pages=1,
                               fetcher=mock_fetcher())
        self.assertEqual(len(result["pages"]), 1)

    def test_single_argument_fetcher_supported(self):
        def fetch(url):
            return {"status": 200, "headers": {"content-type": "text/html"},
                    "body": "<html><title>One</title></html>", "url": url}
        result = crawler.crawl("http://target.test/", confirm=True,
                               fetcher=fetch)
        self.assertEqual(result["pages"][0]["title"], "One")

    def test_auth_comparison_embedded_and_standalone(self):
        result = crawler.crawl(
            "http://target.test/", confirm=True, max_depth=3,
            fetcher=mock_fetcher(),
            auth_headers={"Authorization": "Bearer test-token"})
        comparison = result["auth_comparison"]
        self.assertIn("http://target.test/admin",
                      comparison["only_authenticated"])
        changes = {c["url"]: c for c in comparison["status_changes"]}
        self.assertEqual(changes["http://target.test/dash"]["anon_status"], 401)
        self.assertEqual(changes["http://target.test/dash"]["auth_status"], 200)
        # The token itself must not leak into results.
        self.assertNotIn("test-token", json.dumps(result))
        standalone = crawler.compare_auth_states(
            {"pages": [{"url": "http://x/", "status": 200}]},
            {"pages": [{"url": "http://x/", "status": 200},
                       {"url": "http://x/a", "status": 200}]})
        self.assertEqual(standalone["only_authenticated"], ["http://x/a"])

    def test_redirect_off_origin_not_followed(self):
        def fetch(url, headers):
            return {"status": 302,
                    "headers": {"location": "http://169.254.169.254/"},
                    "body": "", "url": url}
        result = crawler.crawl("http://target.test/", confirm=True,
                               fetcher=fetch)
        self.assertEqual(len(result["pages"]), 1)
        self.assertEqual(result["pages"][0]["status"], 302)

    def test_openapi_analysis(self):
        document = {
            "openapi": "3.0.0",
            "info": {"title": "Shop", "version": "1"},
            "servers": [{"url": "https://api.target.test"}],
            "components": {"securitySchemes": {
                "key": {"type": "apiKey", "in": "query", "name": "api_key"}}},
            "paths": {
                "/users/{user_id}": {"get": {
                    "operationId": "getUser",
                    "parameters": [{"name": "user_id", "in": "path",
                                    "required": True}]}},
                "/admin/export": {"post": {
                    "security": [{"key": []}], "deprecated": True,
                    "requestBody": {"content": {}}}},
                "/upload": {"post": {"requestBody": {"content": {
                    "multipart/form-data": {}}}}},
            },
        }
        result = crawler.analyze_openapi(document)
        self.assertEqual(result["summary"]["endpoints"], 3)
        self.assertEqual(result["summary"]["unauthenticated"], 2)
        joined = " ".join(result["checks"])
        self.assertIn("BOLA", joined)
        self.assertIn("uploads", joined)
        self.assertIn("query string", joined)
        # JSON-string documents are accepted too.
        self.assertEqual(crawler.analyze_openapi(json.dumps(document))
                         ["summary"]["endpoints"], 3)

    def test_graphql_analysis_and_query(self):
        query = crawler.graphql_introspection_query()
        self.assertIn("__schema", query)
        document = {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [
                    {"name": "user", "args": [{"name": "id"}],
                     "type": {"name": "User"}},
                    {"name": "debugInfo", "args": [],
                     "type": {"name": "String"}}]},
                {"name": "Mutation", "kind": "OBJECT", "fields": [
                    {"name": "resetPassword", "args": [{"name": "token"}],
                     "type": {"name": "Boolean"}}]},
                {"name": "User", "kind": "OBJECT", "fields": [
                    {"name": "passwordHash", "args": [],
                     "type": {"name": "String"}}]},
                {"name": "__Schema", "kind": "OBJECT", "fields": []},
            ],
            "directives": [{"name": "include"}],
        }}}
        result = crawler.analyze_graphql_introspection(document)
        self.assertEqual(result["summary"]["queries"], 2)
        self.assertEqual(result["summary"]["mutations"], 1)
        self.assertIn("User.passwordHash", result["sensitive_fields"])
        self.assertNotIn("__Schema", result["types"])
        self.assertTrue(any("object-level" in c for c in result["checks"]))


# --------------------------------------------------------------------------
# Password lab
# --------------------------------------------------------------------------

class PasswordLabTests(unittest.TestCase):
    def test_weak_common_password(self):
        result = password_lab.analyze_password("password123")
        self.assertTrue(result["is_common"])
        self.assertLessEqual(result["score"], 1)
        self.assertFalse(result["policy_passed"])
        self.assertTrue(result["issues"])

    def test_strong_passphrase(self):
        result = password_lab.analyze_password("Tr0ub4dor&3xtra-Long-Horse!")
        self.assertGreaterEqual(result["score"], 3)
        self.assertTrue(result["policy_passed"])
        self.assertIn("offline_fast_hash", result["crack_times"])

    def test_sequence_and_policy_override(self):
        result = password_lab.analyze_password("qwertyuiop",
                                               {"min_length": 8})
        self.assertTrue(result["has_sequence"])
        self.assertTrue(result["policy_checks"]["min_length"])
        self.assertFalse(result["policy_checks"]["no_sequences"])

    def test_mutations_deterministic_deduped_limited(self):
        first = password_lab.mutate_passwords(["dragon", "Dragon"], limit=50)
        second = password_lab.mutate_passwords(["dragon", "Dragon"], limit=50)
        self.assertEqual(first, second)
        self.assertEqual(len(first), len(set(first)))
        self.assertLessEqual(len(first), 50)
        self.assertIn("Dragon", first)
        self.assertIn("dr@90n", first)
        self.assertTrue(any(c.endswith("123") for c in first))
        self.assertEqual(password_lab.mutate_passwords(["x"], limit=0), [])

    def test_hashcat_rules(self):
        rules = password_lab.hashcat_rules()
        self.assertIn("c $1 $!", rules)
        self.assertIn("sa@", rules)
        self.assertEqual(len(rules), len(set(rules)))
        self.assertTrue(password_lab.hashcat_rules_text().endswith("\n"))

    def test_usernames_from_names(self):
        names = password_lab.usernames_from_names(
            ["Ziad Elbadrashini", "salma.ahmed@example.com"])
        for expected in ("ziad.elbadrashini", "zelbadrashini",
                         "ziad_elbadrashini", "salma.ahmed", "sahmed"):
            self.assertIn(expected, names)
        self.assertEqual(len(names), len(set(names)))

    def test_markov_deterministic_and_novel(self):
        training = ["dragon2024", "shadow99", "sunshine1", "monkey123",
                    "football7", "charlie2023", "superman1", "killer99"]
        first = password_lab.markov_generate(training, 8, seed=42)
        second = password_lab.markov_generate(training, 8, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 8)
        self.assertTrue(all(len(c) >= 6 for c in first))
        with self.assertRaises(ValueError):
            password_lab.markov_generate([], 3, seed=1)


# --------------------------------------------------------------------------
# Extra crypto
# --------------------------------------------------------------------------

class CryptoExtraTests(unittest.TestCase):
    def test_mt19937_clone_predicts(self):
        rng = random.Random(20261213)
        outputs = [rng.getrandbits(32) for _ in range(624)]
        expected = [rng.getrandbits(32) for _ in range(25)]
        result = crypto_extra.mt19937_clone(outputs)
        self.assertEqual(len(result["state"]), 624)
        self.assertEqual(result["clone"].next_outputs(25), expected)
        self.assertEqual(crypto_extra.clone_from_outputs(outputs, 25),
                         expected)

    def test_mt19937_clone_with_surplus_outputs(self):
        rng = random.Random(7)
        outputs = [rng.getrandbits(32) for _ in range(700)]
        expected = [rng.getrandbits(32) for _ in range(10)]
        self.assertEqual(crypto_extra.clone_from_outputs(outputs, 10),
                         expected)
        with self.assertRaises(ValueError):
            crypto_extra.mt19937_clone([1, 2, 3])

    def test_lcg_known_modulus(self):
        modulus, a, c, state = 2 ** 31, 1103515245, 12345, 42
        states = []
        for _ in range(6):
            states.append(state)
            state = (a * state + c) % modulus
        result = crypto_extra.crack_lcg(states, modulus=modulus)
        self.assertEqual(result["a"], a)
        self.assertEqual(result["c"], c)
        self.assertEqual(result["next"], state)
        self.assertTrue(result["verified"])

    def test_lcg_unknown_modulus(self):
        modulus, a, c, state = 2 ** 32, 1664525, 1013904223, 987654321
        states = []
        for _ in range(10):
            states.append(state)
            state = (a * state + c) % modulus
        result = crypto_extra.crack_lcg(states)
        self.assertEqual(result["modulus"], modulus)
        self.assertEqual(result["multiplier"], a)
        self.assertEqual(result["increment"], c)
        self.assertEqual(result["next"], state)

    def test_ecc_arithmetic_known_curve(self):
        # y^2 = x^3 + 2x + 2 (mod 17); (5, 1) has order 19.
        a, b, p, point = 2, 2, 17, (5, 1)
        self.assertTrue(crypto_extra.ecc_is_on_curve(point, a, b, p))
        self.assertEqual(crypto_extra.ecc_point_add(point, None, a, p), point)
        self.assertEqual(crypto_extra.ecc_point_multiply(1, point, a, p), point)
        self.assertEqual(crypto_extra.ecc_point_multiply(2, point, a, p),
                         crypto_extra.ecc_point_add(point, point, a, p))
        self.assertIsNone(crypto_extra.ecc_point_multiply(19, point, a, p))
        self.assertEqual(crypto_extra.ecc_point_order(point, a, p), 19)
        self.assertEqual(crypto_extra.ecc_point_multiply(-1, point, a, p),
                         (5, 16))

    def test_small_subgroup_lab_recovers_residue(self):
        lab = crypto_extra.ecc_small_subgroup_lab(secret=12345)
        self.assertTrue(lab["verified"])
        self.assertEqual(lab["recovered_residue"], 12345 % lab["order"])
        self.assertLessEqual(lab["order"], 12)
        curve = lab["curve"]
        self.assertTrue(crypto_extra.ecc_is_on_curve(
            lab["attacker_point"], curve["a"], curve["b"], curve["p"]))

    def test_timing_helper_detects_gap(self):
        rng = random.Random(3)
        samples = {"wrong": [rng.gauss(10, 0.4) for _ in range(60)],
                   "right_prefix": [rng.gauss(14, 0.4) for _ in range(60)]}
        result = crypto_extra.analyze_timing(samples)
        self.assertTrue(result["likely_leak"])
        self.assertEqual(result["slowest"], "right_prefix")
        self.assertGreater(abs(result["welch_t"]), 4)

    def test_timing_helper_inconclusive_and_single(self):
        rng = random.Random(4)
        samples = {"a": [rng.gauss(10, 1.0) for _ in range(40)],
                   "b": [rng.gauss(10.05, 1.0) for _ in range(40)]}
        self.assertFalse(crypto_extra.timing_helper(samples)["likely_leak"])
        single = crypto_extra.analyze_timing([1.0, 2.0, 3.0, 4.0])
        self.assertEqual(single["groups"]["samples"]["median"], 2.5)
        labelled = crypto_extra.analyze_timing(
            [{"label": "x", "time": 5.0}, {"label": "y", "elapsed": 9.0}])
        self.assertEqual(labelled["slowest"], "y")


# --------------------------------------------------------------------------
# Cloud audit
# --------------------------------------------------------------------------

DOCKERFILE = """FROM python:latest
WORKDIR /app
COPY . .
RUN curl -fsSL https://example.com/install.sh | sh
RUN chmod 777 /app
ENV API_KEY=supersecretvalue
EXPOSE 22
CMD ["python", "app.py"]
"""

KUBERNETES = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      automountServiceAccountToken: true
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities:
              add: ["SYS_ADMIN"]
      volumes:
        - name: host
          hostPath:
            path: /
"""

TERRAFORM = """resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "data" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  encrypted = false
  password = "hunter2hunter2"
}
"""

AWS_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::bucket/*"},
    {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
]})


def rules_of(result):
    return {finding["rule"] for finding in result["findings"]}


class CloudAuditTests(unittest.TestCase):
    def test_dockerfile(self):
        result = cloud_audit.audit_text(DOCKERFILE, "Dockerfile")
        self.assertEqual(result["kind"], "dockerfile")
        rules = rules_of(result)
        for expected in ("DOCKER-UNPINNED-BASE", "DOCKER-ROOT-USER",
                         "DOCKER-CURL-PIPE-SHELL", "DOCKER-CHMOD-777",
                         "SECRET-ASSIGNMENT"):
            self.assertIn(expected, rules)
        for finding in result["findings"]:
            self.assertIn(finding["severity"], cloud_audit.SEVERITIES)
            self.assertTrue(finding["evidence"])
            self.assertTrue(finding["remediation"])
        # Secret values are redacted from evidence.
        self.assertNotIn("supersecretvalue", json.dumps(result))

    def test_kubernetes(self):
        result = cloud_audit.audit_text(KUBERNETES, "deploy.yaml")
        self.assertEqual(result["kind"], "kubernetes")
        rules = rules_of(result)
        for expected in ("K8S-PRIVILEGED", "K8S-HOST-NAMESPACE",
                         "K8S-RUN-AS-ROOT", "K8S-HOST-PATH",
                         "K8S-DANGEROUS-CAP", "K8S-IMAGE-LATEST",
                         "K8S-NO-LIMITS"):
            self.assertIn(expected, rules)
        self.assertGreaterEqual(result["summary"]["by_severity"]["critical"], 2)

    def test_terraform(self):
        result = cloud_audit.audit_text(TERRAFORM, "main.tf")
        self.assertEqual(result["kind"], "terraform")
        rules = rules_of(result)
        for expected in ("TF-OPEN-INGRESS", "TF-PUBLIC-S3", "TF-PUBLIC-DB",
                         "TF-UNENCRYPTED", "SECRET-ASSIGNMENT"):
            self.assertIn(expected, rules)

    def test_aws_json(self):
        result = cloud_audit.audit_text(AWS_POLICY, "policy.json")
        self.assertEqual(result["kind"], "aws_json")
        rules = rules_of(result)
        self.assertIn("AWS-IAM-ADMIN", rules)
        self.assertIn("AWS-PUBLIC-PRINCIPAL", rules)
        self.assertIn("AWS-IAM-SERVICE-WILDCARD", rules)

    def test_clean_documents_score_well(self):
        clean = ("FROM python:3.12.4-slim\nWORKDIR /app\n"
                 "COPY app.py .\nUSER 10001\nCMD [\"python\", \"app.py\"]\n")
        result = cloud_audit.audit_text(clean, "Dockerfile")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["summary"]["grade"], "A")

    def test_audit_files_aggregates(self):
        result = cloud_audit.audit_files({
            "Dockerfile": DOCKERFILE, "deploy.yaml": KUBERNETES,
            "main.tf": TERRAFORM, "policy.json": AWS_POLICY})
        self.assertEqual(result["summary"]["files"], 4)
        self.assertEqual(result["summary"]["total"], len(result["findings"]))
        self.assertTrue(all(f["filename"] for f in result["findings"]))
        kinds = {entry["filename"]: entry["kind"] for entry in result["files"]}
        self.assertEqual(kinds["main.tf"], "terraform")
        with self.assertRaises(ValueError):
            cloud_audit.audit_files(["not-a-dict"])


if __name__ == "__main__":
    unittest.main()
