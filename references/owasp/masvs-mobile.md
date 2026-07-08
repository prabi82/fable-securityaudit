# OWASP MASVS — mobile application verification

Load when auditing React Native, Expo, Flutter, or native iOS/Android apps (including
apps built with fable-mobile prototypes converted to production).

## MASVS categories

| Category | Focus |
|----------|-------|
| MASVS-STORAGE | Secure local storage, no secrets in plist/SharedPreferences |
| MASVS-CRYPTO | Keychain/Keystore usage, no hardcoded keys |
| MASVS-AUTH | Biometric/session handling, OAuth in-app browser |
| MASVS-NETWORK | Certificate pinning consideration, TLS only |
| MASVS-PLATFORM | WebView hardening, deep link validation, IPC |
| MASVS-CODE | Jailbreak/root detection (if required), anti-tamper |
| MASVS-RESILIENCE | Obfuscation is optional; real controls preferred |
| MASVS-PRIVACY | Data minimization, consent, tracking transparency |

## Storage checks (MASVS-STORAGE)

- [ ] No API keys, tokens, or passwords in source code or config files committed to repo
- [ ] AsyncStorage / SharedPreferences not used for sensitive tokens (use secure storage)
- [ ] Logs do not print tokens, PII, or auth headers
- [ ] Screenshots of sensitive screens blocked where appropriate (FLAG_SECURE on Android)

**Grep patterns:**

```
(apiKey|api_key|secret|password|token)\s*[:=]\s*['"][^'"]+['"]
AsyncStorage\.(setItem|multiSet)
SharedPreferences
UserDefaults\.standard\.set
```

## Network checks (MASVS-NETWORK)

- [ ] All API calls use HTTPS; no `http://` except localhost dev
- [ ] Certificate pinning documented if required by threat model
- [ ] No `NSAllowsArbitraryLoads` / `android:usesCleartextTraffic="true"` in production builds

## Auth checks (MASVS-AUTH)

- [ ] Refresh tokens stored securely; access tokens short-lived
- [ ] Logout clears all local auth state
- [ ] Deep links cannot bypass login (`myapp://admin` rejected without session)
- [ ] OAuth uses system browser or ASWebAuthenticationSession — not embedded WebView with JS access

## Platform checks (MASVS-PLATFORM)

- [ ] WebViews: JavaScript bridge exposes minimal surface; no `file://` loading
- [ ] Deep link / universal link validation — reject unexpected hosts/paths
- [ ] Exported Android components reviewed (intent filters)

## Binary / build checks

- [ ] ProGuard/R8 or equivalent for release builds
- [ ] Debug flags disabled in release (`__DEV__`, Flipper, Reactotron)
- [ ] `.env` production values not bundled in APK/IPA

## Report mapping

Tag mobile findings with MASVS category + related Top 10 (usually A02, A05, A07).

## References

- [OWASP MASVS](https://mas.owasp.org/MASVS/)
- [OWASP MASTG](https://mas.owasp.org/MASTG/) — detailed test procedures
