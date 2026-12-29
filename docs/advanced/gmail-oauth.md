# Connect your Gmail directly

By default your AI agent searches your Gmail, so the sender, subject and date of the emails it finds pass through your AI provider. With this setup the AccountSweep tool reads those headers itself: your agent sees only the results (site names, dates and suggestions). It also covers your newest 3,000 emails, or your whole inbox, instead of a set of searches.

You don't need this to use AccountSweep. It takes about 10 minutes, once, plus a new sign-in every 7 days for as long as you use it.

**What the tool can see:** the headers and labels of your emails (`gmail.metadata`). Google doesn't let it read the text of an email, send, change or delete anything. It keeps the names of the sites, not the emails.

## 1. Create your own Google client

Google asks for a paid security check before one app may read other people's Gmail. So you create a small private one, just for you. It's free.

1. Open [Google Cloud](https://console.cloud.google.com/projectcreate) with the Google account you want to scan, and create a project. Any name will do, for example "AccountSweep".
2. [Turn on the Gmail API](https://console.cloud.google.com/apis/enableflow;apiid=gmail.googleapis.com) for that project.
3. Open [Branding](https://console.developers.google.com/auth/branding) and press **Get started**. Give the app a name and your email address, and choose **External** as the audience.
4. Open [Audience](https://console.developers.google.com/auth/audience). Leave the status on **Testing**, and under **Test users** add your own Gmail address.
5. Open [Clients](https://console.developers.google.com/auth/clients), press **Create client**, choose the type **Desktop app**, and create it.
6. Download its JSON file. Don't share it, and don't give it to your AI agent.

## 2. Sign in

In your own terminal:

```bash
accountsweep auth gmail --client path/to/the-file.json
```

Your browser opens. Choose your account. Google warns that it hasn't verified the app: that's the one you just made, so continue. Then allow access to your email metadata, and tick its box if there is one.

The tool then says which mailbox it's connected to. You can delete the JSON file: the client and the sign-in are now in your system keychain (Windows Credential Manager, macOS Keychain, or the Secret Service on Linux), never in a file. On Linux that needs a keyring such as GNOME Keyring or KWallet.

## 3. Scan

Ask your agent to check your accounts as usual, or do it yourself:

```bash
accountsweep scan gmail                      # the whole inbox
accountsweep scan gmail --since 2024-01-01   # only from this day on
accountsweep scan gmail --max 5000           # only the newest 5,000
accountsweep breaches
accountsweep list
```

Google allows about 300 emails a minute, so 10,000 emails take about 35 minutes. You can stop with Ctrl+C and run it again: it goes on where it was. After a full scan, the next one reads only new mail.

With an agent, the scan covers the newest 3,000 emails (about 10 minutes, in short runs). For more, run `accountsweep scan gmail` yourself.

## Every 7 days: sign in again

Google ends the sign-in of a client in **Testing** after 7 days. When that happens the tool says so. Run this again; the file isn't needed any more:

```bash
accountsweep auth gmail
```

What was already read isn't read again.

## Check or remove it

```bash
accountsweep auth status   # does it still work?
accountsweep auth revoke   # remove it, here and at Google
```

You can remove it right after a scan; the results stay. `accountsweep purge --yes` removes the connection and all results. You can also remove the access on [your Google account's connections page](https://myaccount.google.com/connections), and delete the project in Google Cloud.

## If something goes wrong

| What you see | What to do |
|---|---|
| Google says "Access blocked" or error 403 `access_denied` | Add your address under **Test users** (step 4) |
| "the Gmail API isn't turned on" | Do step 2, wait a few minutes, try again |
| "type \"Web application\"" | Create a client of type **Desktop app** (step 5) |
| "didn't allow access to your email metadata" | Run `accountsweep auth gmail` again and tick the box |
| "can't use the system keychain" | Unlock it. On Linux, install and start a keyring |
