# Fork upstream sync and releases

## Upstream sync

`.github/workflows/sync-upstream.yml` checks `pingdotgg/t3code` every six hours and can also be
started manually. It merges upstream `main` into the fork, runs the repository build, and only then
pushes the result to fork `main`.

The workflow uses a fast-forward push only. A merge conflict, build failure, or fork `main` move
while the build runs fails the job without pushing. It does not force-push or resolve conflicts.
When a merge conflict stops a run, resolve it locally and push the result before the next run.

After a successful push, the workflow calls `.github/workflows/fork-release-macos.yml` with the
merged commit SHA. That workflow builds and publishes the matching fork desktop release. A push
from the sync job is a normal push, so GitHub Actions on fork `main` still runs the repository's
other checks as usual.

It also calls `.github/workflows/fork-release-ios.yml` to build an unsigned device IPA using the
Personal Team layout (`com.yuzl1.t3code`) and upload it as the `fork-ios-ipa` workflow artifact.
The IPA has no extensions or restricted entitlements and can be re-signed for a device separately.
To build one by hand:

```sh
gh workflow run fork-release-ios.yml --repo yuzl1/t3code -f ref=main
```

## Fork release workflow

`.github/workflows/fork-release-macos.yml` can be called by `sync-upstream.yml` or dispatched by
hand:

```sh
gh workflow run fork-release-macos.yml --repo yuzl1/t3code -f ref=main
```

The workflow runs on GitHub-hosted macOS runners and produces:

- `macos-26` (arm64) and `macos-26-intel` (x64) DMG and ZIP installers.
- `latest-mac.yml` containing both architectures, plus `.blockmap` files for differential updates.
- `SHA256SUMS` covering every DMG and ZIP.
- An app whose `Contents/Resources/app-update.yml` points at `yuzl1/t3code`.

The JavaScript bundle (server, web client and Electron main) is built once on Ubuntu and reused by
both macOS packaging jobs. The release is published atomically as a draft first and becomes public
only after every asset is uploaded. A retry reuses the same draft for that version.

### Version selection

`.github/scripts/fork-release-version.cjs` chooses the next stable `X.Y.Z+yuzl` version:

- Start from `apps/desktop/package.json` at the commit being released.
- Also consider every published, non-draft, non-prerelease release in `yuzl1/t3code`.
- Pick the highest `major.minor.patch` and increment the patch.
- Skip a version whose git tag already exists in the fork, including tags merged from upstream.

Draft and prerelease versions never consume a version number, so a failed build does not leave a
gap. `+yuzl` is semver build metadata, not a prerelease: the version stays on the updater's stable
channel, `latest-mac.yml` keeps its name, and the marker only tells personal fork builds apart. The
iOS workflow pins the IPA's own version with `T3CODE_MOBILE_VERSION` (`2.6.4+yuzl`) for the same
reason.
The fork publishes desktop artifacts only; the CLI installer and `t3 update` keep using the
upstream `pingdotgg/t3code` release archives.

## macOS signing and auto-update

The release workflow signs and notarizes with a Developer ID when the Apple API secrets are
configured, and otherwise signs with the personal certificate in `CSC_LINK`:

| Name                         | Kind                | Purpose                                               |
| ---------------------------- | ------------------- | ----------------------------------------------------- |
| `CSC_LINK`                   | secret              | Developer ID Application certificate (base64 or path) |
| `CSC_KEY_PASSWORD`           | secret              | Certificate password                                  |
| `APPLE_API_KEY`              | secret              | App Store Connect API key contents                    |
| `APPLE_API_KEY_ID`           | secret              | API key ID                                            |
| `APPLE_API_ISSUER`           | secret              | API key issuer ID                                     |
| `MACOS_PROVISIONING_PROFILE` | secret              | Base64 provisioning profile                           |
| `APPLE_TEAM_ID`              | variable or secret  | Ten-character Apple Developer Team ID                 |
| `CLERK_PASSKEY_RP_DOMAINS`   | variable (optional) | Passkey RP domains for signed builds                  |

When all five signing secrets are present, the packaging job writes the API key, decodes the
provisioning profile, passes `--signed` to the build script and notarizes through Apple. When only
`CSC_LINK` and `CSC_KEY_PASSWORD` are present it signs with that personal certificate
(`--personal-sign`) and skips notarization: Squirrel.Mac installs an update whose signature
satisfies the running app's designated requirement, which a stable self-signed certificate does.
When none are present it still builds an unsigned app for local use.

electron-builder looks identities up with `security find-identity -v`, which hides an untrusted
self-signed certificate, and it then skips signing without running the `sign` hook. The personal
path therefore imports the certificate from `CSC_LINK` and adds trust for the code-signing policy
on the ephemeral runner before packaging, so the certificate only has to be self-signed, not
already trusted there.

Without signing credentials:

- Gatekeeper requires a manual approval on first launch (`xattr -dr com.apple.quarantine` or
  System Settings → Privacy & Security).
- Squirrel.Mac cannot reliably install in-place updates. Treat the published DMG/ZIP as a manual
  download until signing is configured.

Partially configured signing credentials fail the packaging job rather than silently producing an
unsigned build.

### Local self-signing on macOS

Local builds can use a fixed self-signed keychain identity so macOS TCC grants and the designated
requirement stay stable across rebuilds, without using an Apple Developer ID:

```sh
./scripts/create-local-signing-identity.sh
```

This imports `T3 Code Local` into the login keychain. To let the release workflow sign with the
same identity, export it as a PKCS#12 and store it as `CSC_LINK` (base64) and `CSC_KEY_PASSWORD`:

```sh
security export -k ~/Library/Keychains/login.keychain-db -t identities -f pkcs12 \
  -P '<password>' -o /tmp/t3-code-local.p12
base64 -i /tmp/t3-code-local.p12 | pbcopy   # paste into the CSC_LINK secret
```

After building a DMG locally, re-sign the app and rebuild the DMG, ZIP, `latest-mac.yml`, and
`SHA256SUMS` with:

```sh
./scripts/sign-local-macos-artifact.sh /tmp/t3code-release/T3-Code-0.1.19+yuzl-arm64.dmg \
  /tmp/t3code-release-local-signed
```

The signed app's designated requirement uses `certificate leaf = H"..."` instead of the ad-hoc
cdhash, so later versions signed by the same local identity keep their permissions. The certificate
is not trusted by Gatekeeper and is not suitable for public distribution; Developer ID signing and
notarization are still required for that and for reliable in-place auto-updates.

## First-time activation

The scheduled sync and release workflows only run from the fork's default branch. Before the
automation is active, the workflow files and the fork's implementation changes must be committed
and pushed to `yuzl1/t3code` `main`. The repository must have Actions enabled and allow workflows
to write contents (`Settings → Actions → General → Workflow permissions`).

After the first push, verify:

```sh
gh workflow list --repo yuzl1/t3code
gh run list --repo yuzl1/t3code --workflow sync-upstream.yml
gh release list --repo yuzl1/t3code
```

The first published release gets the next patch after the current
`apps/desktop/package.json` version. Later sync runs advance it monotonically.

## Local sync

For a local sync, keep the fork's changes on `main` and merge the upstream branch normally:

```sh
git fetch upstream main
git merge upstream/main
vp run build
git push origin main
```
