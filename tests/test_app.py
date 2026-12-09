import asyncio
import copy
import json
import unittest
from urllib.parse import unquote, urlsplit

from src import app as app_module


async def request(method, url, body=None, token=None):
    parsed_url = urlsplit(url)
    body_bytes = json.dumps(body).encode() if body is not None else b""
    headers = [(b"host", b"testserver")]
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))

    response_messages = []
    request_sent = False

    async def receive():
        nonlocal request_sent
        if request_sent:
            return {"type": "http.disconnect"}
        request_sent = True
        return {"type": "http.request", "body": body_bytes, "more_body": False}

    async def send(message):
        response_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(parsed_url.path),
        "raw_path": parsed_url.path.encode(),
        "query_string": parsed_url.query.encode(),
        "root_path": "",
        "headers": headers,
        "client": ("testclient", 123),
        "server": ("testserver", 80),
    }
    await app_module.app(scope, receive, send)
    start = next(message for message in response_messages if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"")
        for message in response_messages
        if message["type"] == "http.response.body"
    )
    return start["status"], json.loads(response_body)


class AdvisorAuthenticationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.original_advisors = app_module.advisors
        self.original_activities = copy.deepcopy(app_module.activities)
        app_module.advisors = {
            "advisor": app_module.Advisor(
                username="advisor",
                password="test-password",
                activities=frozenset({"Chess Club"}),
            )
        }
        app_module._active_tokens.clear()

    def tearDown(self):
        app_module.advisors = self.original_advisors
        app_module.activities.clear()
        app_module.activities.update(self.original_activities)
        app_module._active_tokens.clear()

    async def test_activity_browsing_is_public_but_registration_requires_login(self):
        status, _ = await request("GET", "/activities")
        self.assertEqual(status, 200)

        status, response = await request(
            "POST",
            "/activities/Chess%20Club/signup?email=new-student%40mergington.edu",
        )
        self.assertEqual(status, 401)
        self.assertEqual(response["detail"], "Advisor authentication required")

        status, _ = await request(
            "DELETE",
            "/activities/Chess%20Club/unregister?email=michael%40mergington.edu",
        )
        self.assertEqual(status, 401)

    async def test_login_and_assignment_scope_are_enforced(self):
        status, _ = await request(
            "POST",
            "/auth/login",
            {"username": "advisor", "password": "wrong-password"},
        )
        self.assertEqual(status, 401)

        status, response = await request(
            "POST",
            "/auth/login",
            {"username": "advisor", "password": "test-password"},
        )
        self.assertEqual(status, 200)
        token = response["access_token"]

        status, _ = await request(
            "POST",
            "/activities/Chess%20Club/signup?email=new-student%40mergington.edu",
            token=token,
        )
        self.assertEqual(status, 200)

        status, _ = await request(
            "POST",
            "/activities/Gym%20Class/signup?email=new-student%40mergington.edu",
            token=token,
        )
        self.assertEqual(status, 403)

    async def test_logout_revokes_the_advisor_token(self):
        status, response = await request(
            "POST",
            "/auth/login",
            {"username": "advisor", "password": "test-password"},
        )
        self.assertEqual(status, 200)
        token = response["access_token"]

        status, _ = await request("POST", "/auth/logout", token=token)
        self.assertEqual(status, 200)

        status, _ = await request(
            "POST",
            "/activities/Chess%20Club/signup?email=new-student%40mergington.edu",
            token=token,
        )
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
