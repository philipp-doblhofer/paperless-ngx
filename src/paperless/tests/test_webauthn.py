import json
import secrets
import time

from allauth.mfa import app_settings as mfa_settings
from allauth.mfa.totp.internal import auth as totp_auth
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.messages import get_messages
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse
from fido2.cose import ES256
from fido2.utils import sha256
from fido2.utils import websafe_encode
from fido2.webauthn import AttestationObject
from fido2.webauthn import AttestedCredentialData
from fido2.webauthn import AuthenticatorData
from fido2.webauthn import CollectedClientData
from rest_framework import status

from paperless_testing.factories import UserFactory


class TestWebAuthn(TestCase):
    WEBAUTHN_ENDPOINT = "/api/profile/webauthn/"

    def setUp(self):
        self.user = UserFactory(password="testpassword")
        self.client.force_login(self.user)

    def _enroll(self, *, passwordless=False):
        response = self.client.get(self.WEBAUTHN_ENDPOINT)
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertTrue(response.json()["meta"]["is_authenticated"])
        response = self.client.post(
            "/api/profile/reauthenticate/password/",
            {"password": "testpassword"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        params = {"passwordless": "true"} if passwordless else {}
        response = self.client.get(self.WEBAUTHN_ENDPOINT, params)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        options = response.json()["data"]["creation_options"]["publicKey"]
        self.assertEqual(
            options["authenticatorSelection"]["userVerification"],
            "required",
        )
        self.assertEqual(options["rp"]["id"], "testserver")
        self.assertEqual(
            options["authenticatorSelection"]["residentKey"],
            "required" if passwordless else "discouraged",
        )
        response = self.client.post(
            self.WEBAUTHN_ENDPOINT,
            {
                "name": "Office",
                "passwordless": passwordless,
                "credential": self._create_credential(options),
            },
            content_type="application/json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        meta = response.json()["meta"]
        self.key_codes = meta.get("recovery_codes")
        self.assertEqual(meta["recovery_codes_generated"], bool(self.key_codes))
        return response.json()["data"]["id"]

    def _start_login(self):
        self.client.logout()
        response = self.client.post(
            reverse("account_login"),
            {"login": self.user.username, "password": "testpassword"},
        )
        self.assertRedirects(
            response,
            reverse("mfa_authenticate"),
            fetch_redirect_response=False,
        )
        self.assertNotIn("_auth_user_id", self.client.session)
        return self.client.get(reverse("mfa_authenticate"))

    def _create_credential(self, options):
        self.user_handle = options["user"]["id"]

        # Act as a virtual security key. Exercise allauth's real verification.
        self.key = ec.generate_private_key(ec.SECP256R1())
        credential_id = secrets.token_bytes(32)
        self.key_id = websafe_encode(credential_id)
        attested = AttestedCredentialData.create(
            bytes(16),
            credential_id,
            ES256.from_cryptography_key(self.key.public_key()),
        )
        flags = AuthenticatorData.FLAG
        auth_data = AuthenticatorData.create(
            sha256(b"testserver"),
            flags.UP | flags.UV | flags.AT,
            0,
            attested,
        )
        client_data = CollectedClientData.create(
            "webauthn.create",
            options["challenge"],
            "https://testserver",
        )
        return {
            "type": "public-key",
            "clientExtensionResults": {"credProps": {"rk": True}},
            "id": self.key_id,
            "rawId": self.key_id,
            "response": {
                "clientDataJSON": websafe_encode(client_data),
                "attestationObject": websafe_encode(
                    AttestationObject.create("none", auth_data, {}),
                ),
            },
        }

    def _create_assertion(self, options):
        client_data = CollectedClientData.create(
            "webauthn.get",
            options["challenge"],
            "https://testserver",
        )
        flags = AuthenticatorData.FLAG
        auth_data = AuthenticatorData.create(
            sha256(b"testserver"),
            flags.UP | flags.UV,
            1,
        )
        signature = self.key.sign(
            auth_data + client_data.hash,
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "id": self.key_id,
            "rawId": self.key_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": websafe_encode(client_data),
                "authenticatorData": websafe_encode(auth_data),
                "signature": websafe_encode(signature),
                "userHandle": self.user_handle,
            },
        }

    def _assert_passkey_login_rejected(self, expected_error):
        url = reverse("mfa_login_webauthn")
        options = self.client.get(url, HTTP_ACCEPT="application/json").json()[
            "request_options"
        ]["publicKey"]
        response = self.client.post(
            url,
            {"credential": json.dumps(self._create_assertion(options))},
        )
        self.assertRedirects(
            response,
            reverse("account_login"),
            fetch_redirect_response=False,
        )
        messages = [str(message) for message in get_messages(response.wsgi_request)]
        self.assertIn(expected_error, messages)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_headless_webauthn_management_and_login_are_unavailable(self):
        for client in ("browser", "app"):
            base = f"/api/auth/headless/{client}/v1/"
            for endpoint in ("account/authenticators/webauthn", "auth/webauthn/login"):
                with self.subTest(client=client, endpoint=endpoint):
                    url = base + endpoint
                    response = self.client.get(url)
                    self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
                    response = self.client.post(
                        url,
                        {},
                        content_type="application/json",
                    )
                    self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
            with self.subTest(client=client, endpoint="config"):
                response = self.client.get(base + "config")
                self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_passwordless_login(self):
        key_id = self._enroll(passwordless=True)
        self.assertEqual(
            self.client.get("/api/profile/").json()["security_keys"],
            [{"id": key_id, "name": "Office", "passwordless": True}],
        )
        self.client.logout()
        page = self.client.get(reverse("account_login"), {"next": "/documents/"})
        self.assertContains(page, 'id="passkey_login"')
        self.assertContains(page, 'name="next"')
        url = reverse("mfa_login_webauthn")
        options = self.client.get(url, HTTP_ACCEPT="application/json").json()[
            "request_options"
        ]["publicKey"]
        response = self.client.post(
            url,
            {
                "credential": json.dumps(self._create_assertion(options)),
                "next": "/documents/",
            },
        )
        self.assertRedirects(response, "/documents/", fetch_redirect_response=False)
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))

    def test_second_factor_key_cannot_sign_in_alone(self):
        # Even a discoverable credential must respect the user's opt-in.
        self._enroll()
        self.client.logout()
        self._assert_passkey_login_rejected(
            "Use your password first with this security key.",
        )

    def test_passkeys_respect_disabled_regular_login(self):
        self._enroll(passwordless=True)
        self.client.logout()
        with override_settings(DISABLE_REGULAR_LOGIN=True):
            self.assertNotContains(
                self.client.get(reverse("account_login")),
                'id="passkey_login"',
            )
            self._assert_passkey_login_rejected("Regular login is disabled")

    def test_webauthn_second_factor(self):
        self._enroll()
        page = self._start_login()
        self.assertContains(page, 'id="inputCode"')
        self.assertContains(page, 'id="mfa_webauthn_authenticate"')
        options = page.context["js_data"]["request_options"]["publicKey"]
        self.assertEqual(options["userVerification"], "required")
        self.assertEqual(options["allowCredentials"][0]["id"], self.key_id)
        credential = self._create_assertion(options)
        self.client.post(
            reverse("mfa_authenticate"),
            {"credential": json.dumps(credential)},
        )
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))

    def test_key_enrollment_does_not_return_existing_totp_recovery_codes(self):
        secret = totp_auth.generate_totp_secret()
        code = totp_auth.format_hotp_value(
            totp_auth.hotp_value(secret, int(time.time()) // mfa_settings.TOTP_PERIOD),
        )
        response = self.client.post(
            "/api/profile/totp/",
            {"secret": secret, "code": code},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.json()["recovery_codes"])

        self._enroll()
        self.assertIsNone(self.key_codes)

    def test_key_enrollment_returns_recovery_codes_once(self):
        self._enroll(passwordless=True)
        self.assertTrue(self.key_codes)
        response = self.client.get(
            "/api/auth/headless/browser/v1/account/authenticators/recovery-codes",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertNotIn("unused_codes", response.json()["data"])

    def test_profile_reauthentication_requires_a_session(self):
        self.client.logout()
        for method in ("password", "totp", "webauthn"):
            with self.subTest(method=method):
                response = self.client.post(
                    f"/api/profile/reauthenticate/{method}/",
                    {},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
                self.assertFalse(response.json()["meta"]["is_authenticated"])

    def test_key_management(self):
        key_id = self._enroll()
        response = self.client.put(
            self.WEBAUTHN_ENDPOINT,
            {"id": key_id, "name": "Home"},
            content_type="application/json",
        )
        self.assertEqual(response.json()["data"]["name"], "Home")
        response = self.client.delete(
            self.WEBAUTHN_ENDPOINT,
            {"authenticators": [key_id]},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(self.client.get("/api/profile/").json()["security_keys"], [])

    def test_totp_remains_available_with_a_security_key(self):
        self._enroll()
        secret = totp_auth.generate_totp_secret()
        totp_auth.TOTP.activate(self.user, secret)
        self.assertContains(self._start_login(), 'id="mfa_webauthn_authenticate"')
        code = totp_auth.format_hotp_value(
            totp_auth.hotp_value(secret, int(time.time()) // mfa_settings.TOTP_PERIOD),
        )
        self.client.post(reverse("mfa_authenticate"), {"code": code})
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))

    def test_totp_only_does_not_offer_security_key(self):
        totp_auth.TOTP.activate(self.user, totp_auth.generate_totp_secret())
        self.assertNotContains(self._start_login(), 'id="mfa_webauthn_authenticate"')
