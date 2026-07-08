# Stack pack: Mobile — React Native / Expo / Flutter

## Detection signals

- `package.json` with `react-native`, `expo`
- `pubspec.yaml` (Flutter)
- `android/`, `ios/` directories

## Where things live

| Concern | Location |
|---------|----------|
| Screens | `app/`, `src/screens/`, Flutter `lib/` |
| API client | `services/`, `api/`, axios/fetch wrappers |
| Auth storage | SecureStore, Keychain wrappers, SharedPreferences usage |
| Config | `app.json`, `app.config.js`, `.env`, `AndroidManifest.xml`, `Info.plist` |
| Deep links | `app.json` scheme, intent filters |

## Recommended scanners

```bash
npm audit
node scripts/scan.mjs .
# Also load references/owasp/masvs-mobile.md
```

## Framework footguns

1. **Secrets in source** — API keys in `app.config.js` or committed `.env`
2. **AsyncStorage for tokens** — use `expo-secure-store` / Keychain
3. **HTTP cleartext** — `NSAllowsArbitraryLoads`, `usesCleartextTraffic`
4. **Deep link bypass** — `myapp://admin` without auth check
5. **WebView with JS enabled** loading untrusted URLs
6. **Logging tokens** — `console.log` of auth headers
7. **Debug builds in production** — Flipper, Reactotron, `__DEV__` gates missing
8. **Certificate pinning absent** — document if required by threat model
9. **Biometric auth** bypass via API without re-auth
10. **Exported Android activities** without permission guards

## Hunt patterns

```
AsyncStorage\.(setItem|getItem)
SecureStore|Keychain|EncryptedSharedPreferences
http://(?!localhost)
Linking\.(openURL|addEventListener)
WebView
console\.log.*(token|auth|password|Bearer)
```

## Safe patterns

- Secure storage for refresh tokens
- Certificate pinning for high-security apps
- Deep link validation before navigation
- ProGuard/R8 obfuscation for release Android builds
- No secrets in JS bundle — fetch config from authenticated endpoint

## Cross-reference

Full mobile audit: `references/owasp/masvs-mobile.md`

## ASVS / MASVS focus

MASVS-STORAGE, MASVS-NETWORK, MASVS-AUTH, MASVS-PLATFORM
