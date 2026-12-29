const assert = require("node:assert/strict");
const test = require("node:test");
const { nextForkReleaseVersion } = require("./fork-release-version.cjs");

test("the first fork release is the next patch after the desktop package version", () => {
  assert.equal(nextForkReleaseVersion({ baseVersion: "0.1.18" }), "0.1.19");
});

test("published fork releases advance the patch line monotonically", () => {
  const releases = [
    { tag_name: "v0.1.19", draft: false, prerelease: false },
    { tag_name: "v0.1.20", draft: false, prerelease: false },
  ];
  assert.equal(nextForkReleaseVersion({ baseVersion: "0.1.18", releases }), "0.1.21");
});

test("a newer upstream base version wins over older fork releases", () => {
  const releases = [{ tag_name: "v0.1.19", draft: false, prerelease: false }];
  assert.equal(nextForkReleaseVersion({ baseVersion: "0.2.0", releases }), "0.2.1");
});

test("versions compare numerically rather than lexicographically", () => {
  const releases = [
    { tag_name: "v0.1.9", draft: false, prerelease: false },
    { tag_name: "v0.1.10", draft: false, prerelease: false },
  ];
  assert.equal(nextForkReleaseVersion({ baseVersion: "0.1.8", releases }), "0.1.11");
});

test("drafts, prereleases, and non-stable tags do not consume a version", () => {
  const releases = [
    { tag_name: "v0.1.24", draft: true, prerelease: false },
    { tag_name: "v0.1.23", draft: false, prerelease: true },
    { tag_name: "v0.1.22-nightly.20261229.1", draft: false, prerelease: false },
    { tag_name: "v0.1.21-rc.1", draft: false, prerelease: false },
    { tag_name: "release-test", draft: false, prerelease: false },
    { draft: false, prerelease: false },
    null,
  ];
  assert.equal(nextForkReleaseVersion({ baseVersion: "0.1.18", releases }), "0.1.19");
});

test("a malformed base version is rejected", () => {
  for (const baseVersion of ["", "main", "0.1", "01.2.3", "0.1.2.3"]) {
    assert.throws(() => nextForkReleaseVersion({ baseVersion }), /Invalid base desktop version/);
  }
});
