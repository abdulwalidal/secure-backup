# Google Drive OAuth setup

Secure Backup connects to Google Drive through Google's OAuth 2.0 loopback flow. This guide is for:

- **Maintainers** who build the official release, so people who download the app can sign in without any setup.
- **Contributors and self-builders** who want to use their own Google Cloud project.

## Why people see "Access denied – contact the developer"

Google shows `Error 403: access_denied` when the OAuth consent screen is in **Testing** mode and the account signing in is not on the **Test users** list. Testing mode only allows up to 100 accounts that you list by hand, so it doesn't work for an app anyone can download.

The fix is to **publish the consent screen to Production**. Secure Backup only requests non-sensitive scopes, so publishing does **not** require Google's app verification review.

| Scope | Why | Sensitivity |
|---|---|---|
| `https://www.googleapis.com/auth/drive.file` | Create and read only the files this app uploads (the "Secure Backup Vault" folder). The app cannot see your other Drive files. | Non-sensitive |
| `openid` | Sign-in identity | Non-sensitive |
| `email` | Show which account is connected | Non-sensitive |

## 1. Create the OAuth client

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project, or select an existing one.
2. Go to **APIs & Services → Library** and enable the **Google Drive API**.
3. Go to **APIs & Services → OAuth consent screen** (called **Google Auth Platform** in newer consoles):
   - User type: **External**.
   - Fill in the app name, a user support email and a developer contact email.
   - Privacy policy URL: `https://awstudios.dev/securebackup/privacy` (or your own hosted policy if you fork the app).
   - Scopes: add **only** `.../auth/drive.file`, `openid` and `.../auth/userinfo.email`. Adding a sensitive or restricted scope (for example the full `drive` scope) brings back the verification requirement.
4. Go to **APIs & Services → Credentials → Create credentials → OAuth client ID**:
   - Application type: **Desktop app**. This matters: the app redirects to `http://127.0.0.1:<random port>`, and Google only allows that for Desktop app clients. A "Web application" client fails with `redirect_uri_mismatch`.
   - Copy the **Client ID** and **Client secret**.

> For Desktop app clients, Google requires the client secret at the token endpoint even when PKCE is used. Google documents that installed-app secrets are not treated as confidential, so shipping it inside the app is expected. Never commit it to git anyway: keep it in `.env` or CI secrets.

## 2. Publish the consent screen

On the **OAuth consent screen** (or **Audience**) page, click **Publish app** and confirm. The status should read **In production**.

- With only the scopes above, no verification form is needed.
- Users may see a standard consent screen listing the scopes. That's normal.
- **Don't switch back to Testing.** If you do, everyone outside the Test users list gets "access denied" again.

## 3. Build the app with the credentials

The credentials are compiled into the app at build time.

**Local build:**

```bash
cp src-tauri/.env.example src-tauri/.env    # .env is git-ignored
# edit src-tauri/.env and paste your client ID and secret
npm run tauri build                         # or: npm run tauri dev
```

**Release build (GitHub Actions):** add two repository secrets under **Settings → Secrets and variables → Actions**:

- `SB_GDRIVE_CLIENT_ID`
- `SB_GDRIVE_CLIENT_SECRET`

The release workflow must pass them to the build step, so the installers it publishes work for everyone:

```yaml
      - uses: tauri-apps/tauri-action@v0
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          SB_GDRIVE_CLIENT_ID: ${{ secrets.SB_GDRIVE_CLIENT_ID }}
          SB_GDRIVE_CLIENT_SECRET: ${{ secrets.SB_GDRIVE_CLIENT_SECRET }}
```

Environment variables already set in the shell or CI take precedence over `src-tauri/.env`.

## 4. Bring your own client (no rebuild)

Any user can paste their own Desktop app Client ID and secret into **Settings → Advanced: Google OAuth Client**. This overrides the built-in client on that machine. Saving disconnects the current Google session, because tokens belong to the client that issued them.

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `access_denied` / "contact the developer" | Consent screen in Testing mode and the account isn't a test user | Publish to Production (step 2), or add the account as a test user |
| `redirect_uri_mismatch` | OAuth client type is not **Desktop app** | Create a Desktop app client |
| `invalid_client` | Wrong or deleted client ID/secret | Check `.env`, the CI secrets or the Settings values |
| `client_secret is missing` | Built without a secret | Set `SB_GDRIVE_CLIENT_SECRET` |
| "isn't configured in this build" | The build has no credentials and none are set in Settings | Follow step 3 or step 4 |
| Google says "This app isn't verified" | You added a sensitive or restricted scope | Keep only the three scopes above |
