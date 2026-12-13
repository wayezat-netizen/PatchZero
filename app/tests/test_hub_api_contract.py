import json
import unittest

from fastapi.testclient import TestClient
import httpx

from app.hub_api import HubSettings, create_hub_app


TEST_KEY = 'unit-test-key-for-local-contract-tests'
CONFIG = HubSettings(TEST_KEY, 'http://127.0.0.1:8001/v1', 'test-coder')
HEADERS = {'Authorization': f'Bearer {TEST_KEY}'}
ROUTE = '/api/v1/hub/suggest'
FIXTURE = {
    'requestId': 'fixture-review-1',
    'language': 'Python',
    'findingTitle': 'Page size exceeds the configured limit',
    'ruleId': 'PZ-PY-PAGINATION',
    'file': 'pagination.py',
    'line': 2,
    'excerpt': 'def page_size(raw):\n    return int(raw)',
    'sourceVersionHash': 'a' * 64,
}


def reply(replacement: str) -> httpx.Response:
    return httpx.Response(200, json={'choices': [{
        'finish_reason': 'stop', 'message': {'content': json.dumps({
            'proposedReplacement': replacement,
            'explanation': 'Keep the page size within the allowed range.',
        })},
    }]})


class HubAPIContractTests(unittest.TestCase):
    def client(self, handler, config=CONFIG):
        return TestClient(create_hub_app(config, transport=httpx.MockTransport(handler)))

    def test_returns_patch_using_the_existing_hub_contract(self):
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
            return reply('def page_size(raw):\n    return max(1, min(100, int(raw)))')

        with self.client(provider) as client:
            response = client.post(ROUTE, json=FIXTURE, headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()['supported'])
        self.assertEqual(response.json()['requestId'], FIXTURE['requestId'])
        self.assertIn('proposedReplacement', response.json())

    def test_rejects_invalid_credentials_before_reading_input(self):
        def provider(_):
            self.fail('Unauthenticated requests must not call the provider.')

        with self.client(provider) as client:
            response = client.post(ROUTE, json=FIXTURE, headers={'Authorization': 'Bearer invalid'})
        self.assertEqual(response.status_code, 401)

    def test_input_is_bounded_and_errors_do_not_echo_private_code(self):
        def provider(_):
            self.fail('Invalid requests must not call the provider.')

        with self.client(provider) as client:
            malformed = client.post(ROUTE, json={**FIXTURE, 'sourceVersionHash': 'PRIVATE-FIXTURE'}, headers=HEADERS)
            oversized = client.post(ROUTE, json={**FIXTURE, 'excerpt': 'x' * 40000}, headers=HEADERS)
        self.assertEqual(malformed.status_code, 422)
        self.assertNotIn('PRIVATE-FIXTURE', malformed.text)
        self.assertEqual(oversized.status_code, 413)

    def test_unsupported_findings_skip_model_calls(self):
        def provider(_):
            self.fail('Unsupported findings must not call the provider.')

        with self.client(provider) as client:
            response = client.post(ROUTE, json={**FIXTURE, 'ruleId': 'PZ-HARDCODED-SECRET'}, headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()['supported'])

    def test_unchanged_output_goes_to_manual_review(self):
        with self.client(lambda _: reply(FIXTURE['excerpt'])) as client:
            response = client.post(ROUTE, json=FIXTURE, headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()['supported'])

    def test_recognized_secret_skips_model_calls(self):
        def provider(_):
            self.fail('A recognized secret must not be sent to the model.')

        with self.client(provider) as client:
            response = client.post(ROUTE, json={**FIXTURE, 'excerpt': 'api_key = "fixture-secret-value"'}, headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()['supported'])

    def test_timeout_and_invalid_model_result_return_specific_errors(self):
        def timeout(request):
            raise httpx.ReadTimeout('test timeout', request=request)

        with self.client(timeout) as client:
            self.assertEqual(client.post(ROUTE, json=FIXTURE, headers=HEADERS).status_code, 504)
        with self.client(lambda _: httpx.Response(200, json={'choices': []})) as client:
            self.assertEqual(client.post(ROUTE, json=FIXTURE, headers=HEADERS).status_code, 502)


if __name__ == '__main__':
    unittest.main()
