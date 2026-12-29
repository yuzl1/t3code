const STABLE_VERSION = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const BASE_VERSION = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(?:[-+].*)?$/;

function parseVersion(version, pattern) {
  const match = pattern.exec(String(version).trim());
  return match ? match[1].split(".").map(Number) : null;
}

function compareVersions(left, right) {
  for (let index = 0; index < 3; index++) {
    const difference = left[index] - right[index];
    if (difference !== 0) return difference;
  }
  return 0;
}

// Drafts are excluded so a failed upload can reuse its version. Prereleases are excluded because
// fork releases are stable-only and must never move the stable patch line backwards.
function nextForkReleaseVersion({ baseVersion, releases = [] }) {
  let highest = parseVersion(baseVersion, BASE_VERSION);
  if (!highest) throw new Error(`Invalid base desktop version '${baseVersion}'.`);

  for (const release of releases) {
    if (!release || release.draft === true || release.isDraft === true) continue;
    if (release.prerelease === true || release.isPrerelease === true) continue;
    const tag = release.tag_name ?? release.tagName;
    if (typeof tag !== "string") continue;
    const version = parseVersion(tag, STABLE_VERSION);
    if (version && compareVersions(version, highest) > 0) highest = version;
  }

  // Build metadata, not a prerelease: the app still reads as stable, while the version
  // string tells these personal builds apart from upstream at a glance.
  return `${highest[0]}.${highest[1]}.${highest[2] + 1}+yuzl`;
}

module.exports = { nextForkReleaseVersion };
