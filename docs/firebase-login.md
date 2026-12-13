# Firebase sign-in for the ARIXA console

ARIXA can let analysts sign in with **Google** or **email + password** through Firebase.
Until you set it up, the login page works exactly as before (admin / admin demo login).

How it works:

1. The login page signs the user in with Firebase in the browser.
2. It sends the Firebase **ID token** to ARIXA (`POST /auth/firebase/`, CSRF-protected).
3. ARIXA checks the token itself against Google's public keys: signature, expiry, that it was
   issued for **your** project, and that the email is **verified**.
4. Only emails on your allow list get in. The sign-in (or refusal) is written to the
   chain-of-custody log, with the email, provider and Firebase user id. The token is never logged.

No Firebase service-account key or other secret is needed on the server.

---

## Step 1: Create a Firebase project

1. Open <https://console.firebase.google.com> and sign in with your Google account.
2. Click **Create a project** (or **Add project**).
3. Name it, for example `arixa-forensics`, and click **Continue**.
4. Google Analytics is not needed. Turn it off and click **Create project**.

## Step 2: Register a web app and copy its config

1. On the project's home page, click the **Web** icon (`</>`). Or go to **Project settings** (gear icon),
   then **Your apps**, then **Add app**, then **Web**.
2. App nickname: `ARIXA console`. Leave **Firebase Hosting** unticked. Click **Register app**.
3. Firebase shows a `firebaseConfig` block like this:

   ```js
   const firebaseConfig = {
     apiKey: "AIza...",
     authDomain: "arixa-forensics.firebaseapp.com",
     projectId: "arixa-forensics",
     storageBucket: "...",
     messagingSenderId: "...",
     appId: "1:1234567890:web:abc123..."
   };
   ```

   ARIXA needs only **apiKey, authDomain, projectId and appId**. You can find them again later under
   **Project settings**, then **Your apps**.

   > The web `apiKey` is not a password. It only says which Firebase project to talk to; access is
   > controlled by the allow list below. It still goes in `.env`, not in git.

## Step 3: Turn on the sign-in methods

1. In the left menu, open **Build**, then **Authentication**, then click **Get started**.
2. Open the **Sign-in method** tab.
3. **Google**: click it, switch **Enable** on, choose a **project support email**, and click **Save**.
4. **Email/Password**: click it, switch on the first toggle (**Email/Password**), and click **Save**.
   Leave "Email link (passwordless sign-in)" off.

You can enable just one of the two. The button for a method you didn't enable shows a clear error.

## Step 4: Allow the addresses ARIXA runs on

Go to **Authentication**, then **Settings**, then **Authorized domains**, and click **Add domain** for each address you open ARIXA from:

| Where | Add |
|---|---|
| Local, `http://localhost:8000` | `localhost` (already there by default) |
| Local, `http://127.0.0.1:8000` | `127.0.0.1` |
| Render | your Render host, for example `arixa.onrender.com` |

If you skip this, Google sign-in fails with *"This web address is not in Firebase's Authorized domains list"*.

## Step 5 (optional): Decide who can create accounts

By default anyone can create an email + password account in your Firebase project. That is
safe, because ARIXA still only admits **verified** emails that are on **your allow list**. If you prefer
to create every account yourself:

1. In **Authentication**, then **Settings**, then **User actions**, untick **Enable create (sign-up)**.
2. In **Authentication**, then **Users**, click **Add user** for each analyst.

The first time someone signs in with an email + password account, ARIXA's login page emails them a
verification link. They click it and then sign in again. Google accounts are already verified.

## Step 6: Give ARIXA the config

**Locally**, copy `src/.env.example` to `src/.env` (git ignores `src/.env`) and fill in:

```ini
FIREBASE_API_KEY=AIza...
FIREBASE_AUTH_DOMAIN=arixa-forensics.firebaseapp.com
FIREBASE_PROJECT_ID=arixa-forensics
FIREBASE_APP_ID=1:1234567890:web:abc123...

# Who may sign in: exact emails and/or whole domains ("@yourteam.org"), comma-separated,
# or * to let anyone who registers sign in (see "Open registration" below).
FIREBASE_ALLOWED_EMAILS=you@gmail.com,@yourteam.org

# Keep the admin/admin demo login ("on") or make Firebase the only way in ("off").
ARIXA_DEMO_LOGIN=on
```

### Open registration (`FIREBASE_ALLOWED_EMAILS=*`)

With `*`, anyone who registers can sign in: through **Sign in with Google**, or through **Create account**
followed by the email verification link. The verified-email rule still applies. Each person's first
sign-in is written to the custody log as `ANALYST_REGISTERED`.

> Every registered person sees the whole case: timeline, evidence and reports. That's fine
> locally or for a demo. On a public server holding real evidence, use a list of emails or a domain instead.

ARIXA reads these on every request, so you don't need to restart the server. Reload `/login/`
and a **Sign in with Google** button appears above the demo login.

**On Render**, open the service, then **Environment**, and add the same keys as environment variables.
For a public deployment, set `ARIXA_DEMO_LOGIN=off`. Otherwise anyone can still get in with admin / admin.

## Step 7: Test it

1. Open `/login/` and click **Sign in with Google**. Pick an account that is on the allow list.
2. You land on the start page. The custody log (Evidence tab) shows `ANALYST_AUTHENTICATED` with
   `"method": "firebase"`.
3. Try an account that is **not** on the list. You get *"… is not allowed to use this ARIXA console"*,
   and the custody log shows `ANALYST_LOGIN_REFUSED`.
4. **Sign Out** ends both the ARIXA session and the Firebase browser session.

Automated tests (no network; the Google check is faked):

```powershell
cd django_app
..\src\.venv\Scripts\python.exe manage.py test forensics
```

## Troubleshooting

| Message on the login page | Fix |
|---|---|
| No Google button at all | One of the four `FIREBASE_*` config values is empty or misspelled in `src/.env`. |
| "This web address is not in Firebase's Authorized domains list" | Step 4: add the host you are using (`127.0.0.1`, your Render host). |
| "This sign-in method is not enabled in the Firebase console" | Step 3: enable Google or Email/Password. |
| "The Firebase API key on this server is wrong" | `FIREBASE_API_KEY` doesn't match the web app's `apiKey`. |
| "The browser blocked the Google pop-up" | Allow pop-ups for the site. |
| "… is not allowed to use this ARIXA console" | Add the email (or its `@domain`) to `FIREBASE_ALLOWED_EMAILS`. |
| "Please verify your email address first" | Open the verification email Firebase sent, then sign in again. |
| "This token was issued for a different Firebase project" | `FIREBASE_PROJECT_ID` doesn't match the project the web config came from. |
