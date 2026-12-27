# Two-Factor Authentication (TOTP 2FA) in MBKAuthe v6

MBKAuthe v6 includes RFC 6238 Time-based One-Time Password (TOTP) two-factor authentication, compatible with Google Authenticator, Authy, Microsoft Authenticator, 1Password, and Apple Keychain.

---

## 1. Enabling / Disabling 2FA

Starting in v6.0.1, 2FA support is enabled by default (`MBKAUTH_TWO_FA_ENABLE=true`). You can override or disable it in `.env`:

```env
MBKAUTH_TWO_FA_ENABLE=false
```

Superadmin password and OAuth sign-ins always require 2FA, regardless of this global setting. If a superadmin has not enrolled, those login flows require TOTP setup before creating a session. Superadmin 2FA cannot be disabled from their own security settings or from the admin user editor.

For local testing or controlled special cases, 2FA can be bypassed by setting:

```env
BYPASS_MBKAUTHE_TWO_FA_PROTECTION=true
```

The bypass also skips TOTP verification if the 2FA endpoint is called directly. Keep this variable unset or `false` in production environments.

After each superadmin authentication, MBKAuthe asks whether the sign-in is from their own device; it does not infer this from a device cookie or active sessions. Choosing “Yes” uses the configured session lifetime. Choosing “No” allows the sign-in with a maximum one-hour session and sends an in-app security notification. A separate cancel option abandons the sign-in. The confirmation expires after five minutes.

This is a self-reported choice, not cryptographic device verification. The device cookie is still used for session-management features, but not to decide whether the superadmin considers the device their own.

---

## 2. 2FA Setup Flow

1. User initiates 2FA setup in their security settings.
2. Server generates a base32 secret and `otpauth://` URI using `speakeasy`.
3. Server returns QR code data or setup key to the frontend.
4. User enters the 6-digit confirmation code from their authenticator app.
5. Server verifies the code and records `{ is_enabled: true, two_fa_secret }` in the dedicated `mbkcore_two_factor` table linked to the user.

---

## 3. 2FA Login Flow

When a user with 2FA enabled logs in with username and password:

1. `POST /mbkauthe/api/login` verifies password credentials.
2. Server responds with `200 OK` and `{ success: true, two_factor_required: true, redirect_url: "/dashboard" }`.
3. User submits their current 6-digit code to `POST /mbkauthe/api/verify-2fa`.
4. If valid, the session is created and promoted to fully authenticated status.

---

## 4. Modern Passwordless Alternative: Passkeys

For users seeking seamless, phishing-resistant authentication without entering one-time codes on every sign-in, MBKAuthe provides full **FIDO2 / WebAuthn Passkey** support.

Users can register platform biometric authenticators (Touch ID, Face ID, Windows Hello) or security keys to sign in with a single touch. Passkey authentication completes sign-in directly without a separate TOTP prompt, including for superadmins. See the [WebAuthn & Passkeys Guide](passkeys.md) for full details.
