import json
import unittest

from fastapi.testclient import TestClient
import httpx

from app.hub_api import HubSettings, create_hub_app


TEST_KEY = 'unit-test-key-for-local-contract-tests'
CONFIG = HubSettings(TEST_KEY, 'http://127.0.0.1:8001/v1', 'test-coder')
HEADERS = {'Authorization': f'Bearer {TEST_KEY}'}
ROUTE = '/api/v1/hub/suggest'
SCAN_ROUTE = '/api/v1/hub/scan'
VERIFY_ROUTE = '/api/v1/hub/verify'
FIXTURE = {
    'requestId': 'fixture-review-1',
    'language': 'Python',
    'findingTitle': 'Dynamic code execution detected',
    'ruleId': 'PZ-CODE-EXEC',
    'file': 'app/calc.py',
    'line': 2,
    'excerpt': 'def compute(expr):\n    return eval(expr)',
    'fileContent': 'import ast\n\ndef compute(expr):\n    return eval(expr)\n',
    'sourceVersionHash': 'a' * 64,
}


def reply(replacement: str) -> httpx.Response:
    return httpx.Response(200, json={'choices': [{
        'finish_reason': 'stop', 'message': {'content': json.dumps({
            'proposedReplacement': replacement,
            'explanation': 'Parse literal expressions safely without eval().',
        })},
    }]})


class HubAPIContractTests(unittest.TestCase):
    def client(self, handler, config=CONFIG):
        return TestClient(create_hub_app(config, transport=httpx.MockTransport(handler)))

    def test_scan_endpoint_scans_files_without_executing_repo_code(self):
        with self.client(lambda _: self.fail('Scan must not call LLM')) as client:
            res = client.post(
                SCAN_ROUTE,
                json={
                    'requestId': 'scan-1',
                    'files': [
                        {'path': 'app/pagination.py', 'content': 'def page_size(raw):\n    return int(raw)\n'},
                        {'path': 'web/render.js', 'content': 'export function show(el, x) { el.innerHTML = x; }\n'},
                        {'path': 'requirements.txt', 'content': 'Flask==2.0.1\n'},
                    ],
                },
                headers=HEADERS,
            )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        rules = {item['ruleId'] for item in body['issues']}
        self.assertIn('PZ-PY-PAGINATION', rules)
        self.assertIn('PZ-XSS-SINK', rules)
        self.assertIn('PZ-PY-DEP-VULN', rules)
        self.assertFalse(body['runtimeTested'])
        self.assertEqual(body['runtimeLabel'], 'not runtime tested')

    def test_scan_detects_python_web_vulns_without_flagging_safe_strings_or_params(self):
        sample = '\n'.join([
            'import hashlib, os, sqlite3, subprocess',
            'from flask import Flask, request',
            'app = Flask(__name__)',
            'ADMIN_PASSWORD = "NotARealPassword123"',
            'def search(con):',
            '    q = request.args.get("q", "")',
            '    return con.execute(f"SELECT id FROM t WHERE name = \'{q}\'").fetchall()',
            'def ping():',
            '    return subprocess.check_output("echo " + request.args.get("x", ""), shell=True, text=True)',
            'def read_doc(base):',
            '    with open(os.path.join(base, request.args.get("f", ""))) as fh:',
            '        return fh.read()',
            'def calc():',
            '    return str(eval(request.args.get("e", "0")))',
            'def greet():',
            '    return "<h1>Hi " + request.args.get("u", "") + "</h1>"',
            'def digest():',
            '    return hashlib.md5(b"x").hexdigest()',
            'def safe_msg(p):',
            '    return f"Delete mismatch in {p}, please update and select again"',
            'def safe_sql(con, name):',
            '    return con.execute("SELECT COUNT(*) FROM t WHERE name = ?", (name,)).fetchone()',
        ]) + '\n'
        with self.client(lambda _: self.fail('Scan must not call LLM')) as client:
            res = client.post(
                SCAN_ROUTE,
                json={'requestId': 'scan-web', 'files': [{'path': 'app.py', 'content': sample}]},
                headers=HEADERS,
            )
        self.assertEqual(res.status_code, 200, res.text)
        found = {(i['ruleId'], i['line']) for i in res.json()['issues']}
        self.assertEqual(found, {
            ('PZ-HARDCODED-SECRET', 4),
            ('PZ-SQL-INJECTION', 7),
            ('PZ-CMD-INJECTION', 9),
            ('PZ-PATH-TRAVERSAL', 11),
            ('PZ-CODE-EXEC', 14),
            ('PZ-XSS-SINK', 16),
            ('PZ-WEAK-HASH', 18),
        })

    def test_verify_endpoint_checks_parse_resolution_and_new_issues(self):
        orig = 'def page_size(raw):\n    return int(raw)\n'
        good = 'def page_size(raw):\n    try:\n        return max(1, min(100, int(raw)))\n    except (TypeError, ValueError):\n        return 25\n'
        bad_syntax = 'def page_size(raw):\n    return max(1, min(100, int(raw))\n'
        introduces_issue = 'import hashlib\ndef page_size(raw):\n    hashlib.md5(b"x")\n    return max(1, min(100, int(raw)))\n'

        with self.client(lambda _: self.fail('Verify must not call LLM')) as client:
            ok = client.post(VERIFY_ROUTE, json={
                'requestId': 'v-ok', 'file': 'app/pagination.py', 'line': 1, 'ruleId': 'PZ-PY-PAGINATION',
                'originalContent': orig, 'patchedContent': good,
            }, headers=HEADERS).json()
            syn = client.post(VERIFY_ROUTE, json={
                'requestId': 'v-syn', 'file': 'app/pagination.py', 'line': 1, 'ruleId': 'PZ-PY-PAGINATION',
                'originalContent': orig, 'patchedContent': bad_syntax,
            }, headers=HEADERS).json()
            new_bug = client.post(VERIFY_ROUTE, json={
                'requestId': 'v-new', 'file': 'app/pagination.py', 'line': 1, 'ruleId': 'PZ-PY-PAGINATION',
                'originalContent': orig, 'patchedContent': introduces_issue,
            }, headers=HEADERS).json()

        self.assertTrue(ok['verified'])
        self.assertTrue(ok['parsed'])
        self.assertTrue(ok['issueResolved'])
        self.assertTrue(ok['noNewIssues'])
        self.assertFalse(ok['runtimeTested'])
        self.assertEqual(ok['runtimeLabel'], 'not runtime tested')

        self.assertFalse(syn['verified'])
        self.assertFalse(syn['parsed'])

        self.assertFalse(new_bug['verified'])
        self.assertFalse(new_bug['noNewIssues'])
        self.assertTrue(len(new_bug['newIssues']) >= 1)

    def test_returns_validated_patch_from_model_with_whole_file_check(self):
        def provider(request):
            self.assertEqual(request.url.path, '/v1/chat/completions')
            body = json.loads(request.content)
            self.assertNotIn('tools', body)
            self.assertEqual(body['response_format']['type'], 'json_schema')
            schema = body['response_format']['json_schema']['schema']
            self.assertEqual(set(schema['required']), {'proposedReplacement', 'explanation'})
            self.assertFalse(schema['additionalProperties'])
            passed = json.loads(body['messages'][-1]['content'])
            self.assertEqual(passed['excerpt'], FIXTURE['excerpt'])
            self.assertNotIn('sourceVersionHash', passed)
            return reply('def compute(expr):\n    return ast.literal_eval(expr)')

        with self.client(provider) as client:
            response = client.post(ROUTE, json=FIXTURE, headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertTrue(data['supported'])
        self.assertEqual(data['requestId'], FIXTURE['requestId'])
        self.assertIn('ast.literal_eval', data['proposedReplacement'])
        self.assertEqual(data['verification']['runtimeLabel'], 'not runtime tested')

    def test_rejects_broken_syntax_new_issue_and_prose_as_no_safe_automatic_fix(self):
        for bad_output in [
            'Replace eval with ast.literal_eval to prevent arbitrary code execution.',
            'def compute(expr):\n    return ast.literal_eval(expr',
            'def compute(expr):\n    import subprocess; return subprocess.run(expr, shell=True)',
            FIXTURE['excerpt'],
        ]:
            with self.client(lambda _, out=bad_output: reply(out)) as client:
                response = client.post(ROUTE, json=FIXTURE, headers=HEADERS)
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.json()['supported'], f'Expected rejection for: {bad_output!r}')
            self.assertEqual(response.json()['explanation'], 'No safe automatic fix')

    def test_deterministic_patch_works_without_model_configured(self):
        no_model_cfg = HubSettings(TEST_KEY, None, None)
        pag_req = {
            'requestId': 'det-1',
            'language': 'Python',
            'findingTitle': 'Page size exceeds the configured limit',
            'ruleId': 'PZ-PY-PAGINATION',
            'file': 'app/pagination.py',
            'line': 1,
            'excerpt': 'def page_size(raw):\n    return int(raw)',
            'fileContent': 'def page_size(raw):\n    return int(raw)\n',
            'sourceVersionHash': 'b' * 64,
        }
        with self.client(lambda _: self.fail('Deterministic path must not need model'), config=no_model_cfg) as client:
            res = client.post(ROUTE, json=pag_req, headers=HEADERS)
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        self.assertTrue(data['supported'])
        self.assertIn('min(100', data['proposedReplacement'])
        self.assertEqual(data['verification']['runtimeLabel'], 'not runtime tested')

    def test_rejects_invalid_credentials_before_reading_input(self):
        def provider(_):
            self.fail('Unauthenticated requests must not call the provider.')

        with self.client(provider) as client:
            for url in (ROUTE, SCAN_ROUTE, VERIFY_ROUTE):
                response = client.post(url, json=FIXTURE, headers={'Authorization': 'Bearer invalid'})
                self.assertEqual(response.status_code, 401)

    def test_input_is_bounded_and_errors_do_not_echo_private_code(self):
        def provider(_):
            self.fail('Invalid requests must not call the provider.')

        with self.client(provider) as client:
            malformed = client.post(ROUTE, json={**FIXTURE, 'sourceVersionHash': 'PRIVATE-FIXTURE'}, headers=HEADERS)
            oversized = client.post(ROUTE, json={**FIXTURE, 'excerpt': 'x' * 400000}, headers=HEADERS)
        self.assertEqual(malformed.status_code, 422)
        self.assertNotIn('PRIVATE-FIXTURE', malformed.text)
        self.assertEqual(oversized.status_code, 413)

    def test_secrets_always_skip_model_and_return_no_safe_automatic_fix(self):
        def provider(_):
            self.fail('Secret findings must never call the provider.')

        with self.client(provider) as client:
            r1 = client.post(ROUTE, json={**FIXTURE, 'ruleId': 'PZ-HARDCODED-SECRET'}, headers=HEADERS)
            r2 = client.post(ROUTE, json={**FIXTURE, 'excerpt': 'api_key = "fixture-secret-value"'}, headers=HEADERS)
        self.assertEqual(r1.status_code, 200)
        self.assertFalse(r1.json()['supported'])
        self.assertEqual(r1.json()['explanation'], 'No safe automatic fix')
        self.assertEqual(r2.status_code, 200)
        self.assertFalse(r2.json()['supported'])

    def test_timeout_and_invalid_model_result_return_specific_errors(self):
        def timeout(request):
            raise httpx.ReadTimeout('test timeout', request=request)

        with self.client(timeout) as client:
            self.assertEqual(client.post(ROUTE, json=FIXTURE, headers=HEADERS).status_code, 504)
        with self.client(lambda _: httpx.Response(200, json={'choices': []})) as client:
            self.assertEqual(client.post(ROUTE, json=FIXTURE, headers=HEADERS).status_code, 502)


if __name__ == '__main__':
    unittest.main()
