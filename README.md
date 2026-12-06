# Valystrum Security Pipeline Action

GitHub Action: scan each pull request with Valystrum for leaked secrets, code weaknesses (SAST) and IaC misconfiguration, and block the merge on a critical or high finding.

Scans a pull request for **leaked secrets**, **code vulnerabilities (SAST)** and **IaC
misconfiguration**, and blocks the merge on critical/high findings. Results appear inline on the
PR's Files tab, in the job summary, as a PR comment (with `github-token`), and in Valystrum's
**Dev Pipeline** module and **Findings** register. Pipeline security is part of the Gold plan and
above. This action is licensed under the Apache License 2.0 ([LICENSE](LICENSE)); the Valystrum
platform it calls is not.

Same shape as [`valystrum/valystrum-sbom`](https://github.com/valystrum/valystrum-sbom): one step, one
repository secret, HMAC-signed.


Not on GitHub? The same scan, with the same request, signature, retries and failure rule, comes for
GitLab CI/CD ([github.com/valystrum/valystrum-gitlab-ci](https://github.com/valystrum/valystrum-gitlab-ci)), Azure
Pipelines ([github.com/valystrum/valystrum-azure-pipelines](https://github.com/valystrum/valystrum-azure-pipelines)),
AWS CodeBuild and CodePipeline ([github.com/valystrum/valystrum-aws-codebuild](https://github.com/valystrum/valystrum-aws-codebuild))
and Google Cloud Build ([github.com/valystrum/valystrum-cloud-build](https://github.com/valystrum/valystrum-cloud-build)).
Google Cloud Build numbers no builds, so there the scans of a branch are ordered by the commit's time unless you set a
run number of your own, and a force-push back to an older commit counts as the older scan.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0   # the scan diffs against the base branch

- uses: valystrum/valystrum-pipeline@v2
  with:
    webhook-url: https://app.valystrum.io/api/v1/<org>/pipeline/scan
    webhook-secret: ${{ secrets.CS_WEBHOOK_SECRET }}
```

## What actually runs

Three engines, one findings list. Each finding carries a `kind`, a rule id, `file:line`, a
remediation hint and a CWE where the rule has one.

| Kind | Engine | Covers |
|---|---|---|
| `sast` | Opengrep over a licence-clean rule pack (GitLab's MIT / Apache-2.0 / LGPL-3.0 rules, 422 files) | JS/TS, Python, Java, Go, C#, Scala, Kotlin, Swift, Objective-C |
| `iac` | Trivy's embedded misconfiguration checks, medium and above | Terraform, CloudFormation, Azure Resource Manager templates (JSON), Kubernetes, Helm, Dockerfile |
| `secret` | Valystrum's secret scanner over the diff's added lines | AWS keys, GitHub/Slack tokens, Stripe live keys, private keys, Google API keys, Azure storage keys, Service Bus, Event Hubs, Relay and IoT Hub shared access keys, SAS tokens, Azure DevOps tokens, JWTs, generic API keys |

The rules are **not** maintained by you: they are vendored into the platform's scanner image at a
pinned upstream commit, and they change only when Valystrum moves that pin (or the pinned Opengrep
and Trivy versions) and rebuilds the image.

Not covered: Ruby, PHP and C. GitLab's pack has no MIT, Apache-2.0 or LGPL-3.0 rules for Ruby or
PHP, and its C rules are GPL-2.0, which the platform does not vendor. A file whose path holds a non-ASCII character,
a double quote, a backslash or a control character is read like any other.

Secret severities: AWS access keys, GitHub tokens, Stripe live keys, private keys, Azure storage account keys, Azure
Service Bus, Event Hubs, Relay and IoT Hub shared access keys and Azure DevOps personal access tokens are critical; Google API keys,
Slack tokens and Azure SAS tokens are high; JWTs and generic API keys are medium, so those two are
reported but do not block a merge. The secret scan reads only the lines a change adds. It skips
lockfiles; generated or vendored directories (`node_modules/`, `vendor/`, `dist/`, `build/`,
`out/`, `coverage/`, `.next/`); minified, `.snap` and `.map` files; and `*.example`, `*.sample`,
`*.template` and `*.dist` files. It ignores values that read as placeholders (`example`, `xxxx`,
`placeholder`, `changeme`, `your_key`, `dummy`, `redacted`, `<…>`).

**Code analysis and the IaC checks need file contents.** The engines parse whole files, and a unified
diff carries only hunks, so this action sends the changed files alongside the diff
(`send-file-contents`, on by default). With it off, or above the size cap, the platform scans secrets only, and says so (`scanned.checks` is `["secrets"]`, the job
summary and the PR comment name what was skipped) rather than reporting a silent zero.

Trivy checks a Terraform module as a whole, so a change to one `.tf` or `.tf.json` file also sends every other
Terraform file in its directory (`*.tf`, `*.tf.json`, `*.tfvars` and `*.tfvars.json`, not its subdirectories), after
the changed files and within the same caps, with the list of them (`modules`). Valystrum counts a Terraform file as
read only when every file on its directory's list arrived: a module read in part can miss a finding that is still
there.

## Setup

The action runs in `bash` on the runner and needs `git`, `jq`, `curl`, `openssl` and `base64`.
GitHub-hosted runners have them; install them on a self-hosted runner.

**1. Get the CI secret** (once per repository; if you already run the SBOM action for this repo,
you have it and can skip to step 2). An organisation owner or admin issues it under
**Settings → CI pipeline keys** in Valystrum. Issuing a key again there for the same repository
rotates its secret, and every workflow signing with the old one (the SBOM action included) then
gets HTTP 401 `Invalid signature`. An owner or admin can also call the endpoint with their
signed-in session's cookie (an auditor API key is read-only and is refused). Each named repository
counts against the plan's repository allowance (see **Managing keys** below).

```bash
curl -X POST https://app.valystrum.io/api/v1/<org>/pipeline/config \
  -H "content-type: application/json" -H "cookie: <your signed-in session cookie>" \
  -d '{"repo": "acme/web-api"}'
```

The response contains `webhookSecret` (`cs_wh_…`), shown **once**. Re-running the call does not
rotate it unless you pass `{"repo": "acme/web-api", "regenerateSecret": true}`.

**2. Add it as a repository secret** (`Settings → Secrets and variables → Actions`), named
`CS_WEBHOOK_SECRET`. Pull requests from forks and from Dependabot cannot read it (see
Troubleshooting).

**3. Copy [`examples/security-scan.yml`](examples/security-scan.yml)** to
`.github/workflows/security-scan.yml` and replace `acme` in the `webhook-url` with your org slug.
The example also scans every push to `main`; if your default branch has another name, change
`branches: [main]` to it. A push run diffs against the commit before the push and posts no PR comment; its
results are in the job summary and in Valystrum. The push runs on the default branch are how Valystrum's
default-branch rule (see [What a later scan closes](#what-a-later-scan-closes)) reads your code. The action takes your
default branch's name from the event (`github.event.repository.default_branch`), not from the workflow, so a push
trigger on another branch leaves the default branch unread. The example also runs on `delete`, so Valystrum hears
when a branch is deleted (see [What a later scan closes](#what-a-later-scan-closes)).

**4. Make the job a required status check** on the target branch (branch protection or a
ruleset). The action fails the job; only a required check keeps a pull request with a failed job
from being merged.

**Managing keys.** `GET /api/v1/<org>/pipeline/config` lists the active keys (never their secrets),
and **Settings → CI pipeline keys** lists and revokes them too. `PATCH .../pipeline/config/<keyId>`
changes a key's repository or label and leaves its secret alone (a new repository takes the old one's findings
along: see Troubleshooting, HTTP 401), and
`DELETE .../pipeline/config/<keyId>` revokes it. Gold includes 100 repositories and Enterprise is
custom. From Gold, 25 more repositories are an add-on, priced on the [price list](https://valystrum.com/pricing). Rotating or
relabelling a live key never spends a slot, revoking one returns its slot, and a new repository, or a
revoked key issued again, over the allowance is refused with `QuotaExceeded`. Every key names its repository: a call without `repo` is refused with
HTTP 400. A repository without a key of its own gets HTTP 401 `Invalid signature: sign with this repository's CI key`
on every run, which fails the job (with `fail-on-error: false` it passes with a warning): nothing is scanned and no
finding closes until it signs with a key of its own.

The organisation-wide key is retired. A key issued without a repository shows under **Settings → CI pipeline keys** as
"organisation-wide (retired: no scan accepts it, revoke it)", and the **Dev Pipeline** module lists a repository that
signed with it as "no key" (or "never analysed" while none of its scans ran code analysis), and its own page says it
has no key of its own. Issue a key for each repository that still signs with it (step 1, one repository of the
allowance each) and put its secret in that repository's `CS_WEBHOOK_SECRET`. The SBOM action signs with the same
secret, so it needs the new one too. Then revoke the organisation-wide key.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `webhook-url` | yes | none | `https://app.valystrum.io/api/v1/<org>/pipeline/scan` |
| `webhook-secret` | yes | none | Repository CI secret (`cs_wh_…`) |
| `base-ref` | no | the pull request's base SHA; on a push, the commit before the push | Ref to diff against. The first push of a new branch diffs against the parent commit (`HEAD~1`); a base not in the clone falls back to it too, with a warning |
| `paths` | no | none | Space-separated pathspecs that limit the diff, and so the secret scan, e.g. `infra/ app/`. A file renamed or moved into or out of them is kept with both its paths, so its findings move with it. The changed files sent for code analysis and the IaC checks are not limited by it: every changed file is sent, within the size caps |
| `send-file-contents` | no | `true` | Send changed files so code analysis and the IaC checks can run; without them only secrets are scanned |
| `fail-on-findings` | no | `true` | Fail the job when the scan reports `passed=false` |
| `fail-on-error` | no | `true` | Fail the job when the scan endpoint is unreachable or refuses the request (HTTP 413 over 2 MB included), answers that it could not complete the scan (`error` in the answer), did not finish checking the files it was sent (its code and IaC scanner timed out, failed or is not configured), or could not read every line of the change for secrets (a file of the diff it could not read, a binary file read only in part or not at all): nothing, or not everything, was checked. Only `false` lets such a job pass, with a warning, which accepts that a change nobody checked goes through ([What blocks a merge](#what-blocks-a-merge)) |
| `github-token` | no | none | Lets Valystrum post the findings as one comment on the pull request, updated in place on each run (none on a push run). The token travels inside the signed request and is used to post the comment, never stored |

## Outputs

| Output | Description |
|---|---|
| `passed` | `'true'` when the scan ran and finished and no critical/high finding blocks the merge (see [What blocks a merge](#what-blocks-a-merge)) |
| `checked` | `'false'` when the scan did not run or did not finish, so nothing (or not everything) was checked, and when there was nothing to scan; else `'true'` |
| `findings` | Number of findings |
| `scan-id` | Valystrum scan id |

When the scan did not run or did not finish, `passed` and `checked` are `'false'`, whatever `fail-on-error` says,
and `findings` is `0` (`scan-id` is empty or the id the answer gave), so a later step that runs `if: always()` never
reads such a scan as a pass. With nothing to scan, the job passes and `passed` and `checked` stay `'false'`: nothing was
checked. Both start `'false'` and turn
`'true'` only when a scan finishes, so a step that stopped early (an empty `webhook-secret`, a failed diff) and a
`delete` run, which scans nothing, read `'false'`.

## What blocks a merge

`passed` is `false` when **any critical or high** finding is present, of any kind, unless it was decided on in
Valystrum or silenced inline (both below), and the job then fails (`fail-on-findings: true`). Opengrep severities
map to Valystrum's four levels (ERROR→high, WARNING/MEDIUM→medium, INFO→low), with directly exploitable weakness classes
(CWE-78/89/94/95/502/798/918: command and SQL injection, code injection, unsafe deserialization,
hardcoded credentials, SSRF) raised to **critical**. Code analysis and the IaC checks read each changed file whole,
so a critical or high finding already in a file the change touches fails the job too, even on a line the change did
not touch. The secret scan reads only the lines the change adds.

**A scan that did not run, or did not finish, fails the job.** A change nobody checked must not pass
as one that was checked. A scan the platform could not complete still answers HTTP 200, with
`passed: true` and an `error` (`scan_error`): nothing was checked. A 200 that is not one JSON object
carrying a verdict (a proxy's page, an empty body, two documents, an object without a boolean `passed`
and a list of `findings`, one whose `scanned` or `scanned.checks` has the wrong shape, or one that
lists `errors`) is read the same way, as `unreadable answer` or `errors in the answer`. Any other
answer (a 401, 403, 413 or 429, a 5xx after three attempts, or no answer at all, a timeout included)
means the scan did not run. When the files went and the platform's code and IaC scanner answered
anything but `ok` (it timed out, failed, is not configured, read none of them, or the answer names no
status), the answer carries no `error`: `scanned.sastStatus` says which, and `scanned.checks` names
only the checks that finished (a finding from the one that did still gates the merge). The same holds
when the changed files took the request over 2 MB and went without their contents, so no code or IaC
check ran at all, and when Valystrum could not read every line of the change for secrets: a file of the diff it could
not read (`scanned.filesUnread`), or a binary file read only in part or not at all (see Size limits). A scan whose code
scanner was busy or timed out (it serves every organisation from two
slots) first goes again, whole, at most three tries 15 to 25 seconds apart, each a scan of its own in
Valystrum; a timeout on the third counts as above. So does a clone whose history is cut off, when the
action cannot deepen it and no diff shows the change: use `fetch-depth: 0` on `actions/checkout`. A
change of documents only passes only when the code scanner answers `ok`, as any other change. The job
fails on all of these, the last two once the summary and the findings are
written, with an error that says what happened, that nothing (or not everything) was checked, and how
to opt out.
`fail-on-error: false` is that opt-out: each of these then passes with a warning that says what
was not checked, and you accept that a change nobody checked, an outage of Valystrum's or a request
over 2 MB, goes through. On by default since v2.0.0; off in v1.2 and before.

Each finding is also recorded as a Finding in Valystrum, one per repository, rule and file. A later scan that still trips the rule refreshes it, and reopens it if it was resolved ([What a later scan
closes](#what-a-later-scan-closes) says which scans count, and what one that no longer finds it does).

A finding someone decided on in Valystrum does not block. One marked accepted risk or false positive there is
still reported (the scan's answer gives a critical or high one its `verdict`, `accepted_risk` or `false_positive`) and
no longer fails the job; resolving one does not count (a scan that finds it again reopens it, and it blocks). A verdict covers its rule in
that file, not one line, so a new match of the same rule in the same file (a second key of the same kind, say) does
not fail the job either. If Valystrum cannot read your verdicts during a scan, none of them takes a finding off the
gate.

A `nosemgrep` comment in code, or `trivy:ignore:<check>` (or tfsec's `tfsec:ignore:<check>`) in an infrastructure
file, silences a finding too, on the record: the scan's answer still reports it, with `suppressed: true`, it does not
fail the job, and Valystrum records it as an accepted risk naming the file, line and commit, so its register shows what
was silenced, where and in which commit. Take the comment out and the next scan fails on it again. A finding an
infrastructure comment silences is reported only when the scanner's second pass, with the comment set aside, also
finished; otherwise it is not reported at all.

The secret scan reads one comment, so that a made-up value in your tests no longer fails the job: a comment that starts
with `valystrum:fixture-secret <reason>` declares a test fixture. Put it after the value on the same line, or alone on
the line above it; give a reason in words (at least 10 characters), and keep values out of it:

```ts
// valystrum:fixture-secret made-up token the push route tests feed the handler
const TOKEN = "ghp_...";
const OTHER = "ghp_..."; // valystrum:fixture-secret the expired token the refresh test expects
```

This changes the default for anyone who can push: one comment takes that secret off the job's verdict. What keeps it
honest is that nothing is hidden:

- A declared fixture is still reported (the scan's answer gives it `fixture`, the reason), the job summary and the pull
  request comment say how many the change declared, and every declaration is written to your audit trail when it is
  made. It does not fail the job and never enters the Secrets inventory, so the declaration itself asks for no
  rotation. Two rotation asks still come: one Valystrum made for that kind of secret in that file before the
  declaration stands, and once a declared value leaves a file whose declaration was never proven, Valystrum asks about
  it as about any secret gone.
- Valystrum records it as an accepted risk naming the file, line, commit and your reason only when the action sent the
  whole file (`send-file-contents`, on by default), the file holds the line where the change puts it, and no other line
  of it holds an undeclared secret of the same kind. A secret Valystrum has already seen undeclared in that file is never
  recorded this way: it stays open for a person, whatever a later comment says.
- The marker declares only where it starts a comment: not inside a string, and on its line only what comes before it.
  A marker without a reason in words declares nothing, and neither does one whose comment holds a secret (also one
  broken by an invisible character or a single space), or whose line holds a secret neither side of it accounts for.
  Any word of 16 characters or more that is not lower-case letters and hyphens (a file path, an identifier, a piece of
  a key) also makes the marker declare nothing: the finding says to write the reason in words. Nothing of a refused
  comment is kept. A secret on any other line is reported as before, and so is a code-analysis finding on a declared
  line: a declaration covers the secret only.
- When the change removes the comment above an unchanged secret, makes its reason too short, replaces it with other
  text or puts a line between it and the secret, the next scan of that change reads the secret again and fails on it. A
  comment reworded to another valid reason still declares it. Once the whole file is sent on the branch that decides
  the finding (the default branch once it has read the file), Valystrum also reopens the record whenever the file holds
  that kind of secret undeclared, whatever the diff showed, and reads it into the Secrets inventory as any new secret.

The declaration is meant for test fixtures written in good faith. It is not a control against a person who can push
and wants to hide a real secret: such a person can commit it in another form the scan does not recognise. What it
gives you is that a declaration is never silent: it is in the change for its reviewer, counted in the summary and
recorded in your audit trail. The reason is the committer's own text, kept up to its first 200 characters, so a value
typed into it with more than one plain space inside is stored as typed.

A real credential behind the marker is still a leak: the person who reviews the change sees the marker beside the value
and the count in the summary. To take any other secret off the gate, mark it an accepted risk or a false positive in
Valystrum.

The **Dev Pipeline** scan page counts the critical and high findings taken off the gate. The job summary, the inline
annotations and the PR comment do not mark a decided or silenced finding yet: they list it like any other finding of
its severity, a critical or high one as an error, even when `passed` is `'true'` and the job passes.

When the most severe IaC finding names a resource Valystrum knows (a cloud resource or an asset
whose name contains it), the PR comment adds a blast radius. It counts the records related directly
to that resource and the failing automated controls linked to it. The comment lists the three most severe findings, and the job summary the
twenty most severe; the rest are in Valystrum under the scan id.

### What a later scan closes

A scan that read a file in full and no longer finds a finding there closes it; a secret stays open and asks you to
confirm its rotation. What counts as read: a file the change deletes, for every kind of finding, secrets included; a code or
IaC file the action sent whole whose engine finished and could parse it; and, for a secret, a file the action sent
whole that the secret scan does not skip, which Valystrum reads again in full (the scan itself reads only the added
lines). So a scan without file contents closes only the findings of a file the change deletes or renames away (and, on
the default branch, what only a deleted branch carried: see below), and an engine that timed out or failed closes
nothing of its kind. A Terraform file counts only when its whole directory arrived (see
[What actually runs](#what-actually-runs)), and a file in a local module only when Trivy loaded that module, so a module
called with `count = 0` or an empty `for_each` is not read. A file where the scan reports a leaked secret is not read
for code and IaC findings, since a finding on the secret's own line is reported once, as the secret.

A finding whose rule the scan no longer runs (Valystrum moved its rule pack, a scanner's version or the IaC severity
floor, and that rule did not run) is not taken for fixed: a critical or high one stays open with the note `No longer
checked by the code scan of <day>: the check that raised it was retired. Confirm it is fixed, then close it`, and a
lower one is resolved with `Resolved by the code scan of <day>: no longer checked, as the scan's rules changed and no
longer run the rule that raised it`.

A closed finding is resolved with the note `Fixed: not found by the code scan of <day>`, and its open remediation
items move to ready for verification (a linked Jira or ServiceNow ticket gets the note as a comment), for a person to
verify and close. If the ticketing system cannot take a comment just then (it is down, limiting requests or not
answering), Valystrum sends it again after 1, 2, 4 and 8 minutes; one it refuses with a reason, such as a deleted
ticket or a disconnected integration, is not sent again. The close is not waited for: Valystrum answers the job without
it, so neither the job's result, its summary nor the PR comment says what closed. A close that fails is kept, and the
repository's next completed scan, on any branch, runs it again before its own close (up to twenty kept closes at a
time, oldest first). Each kept close runs in the order of the scan that failed, so it decides nothing a later scan has
read since. Until then what it would have closed stays open, and a retry that fails again is kept for the scan after
that. A finding you accepted or marked a false positive is never closed or reopened by a scan. One you reopened by
hand stays open until a scan finds it again, and only a later scan that no longer finds it closes it.

A finding a later scan finds again after it was closed (a scan of a branch that decides it, see below) is reopened,
and its remediation items waiting for verification go back to in progress, with a comment on their Jira or
ServiceNow ticket that the finding was found again. An item a person closed stays closed.

A leaked secret recorded in **Data Security → Secrets** follows the same rule (and the branch rule below): when a
scan deletes its file, or sends
that file whole without the secret, and no other file the scan sent whole still holds the same value (for a private
key, only its own file counts, under its new name when the change renamed it), the finding copied from it into the
register (see [Secrets are never echoed](#secrets-are-never-echoed)) asks you to confirm the rotation, as a pipeline
secret does. A scan never closes it.

The action sends the run's id (`sequence`, `github.run_id`), the commit's time (`committedAt`) and your repository's default branch
(`defaultBranch`). `committedAt` is the checked-out commit's committer time as git records it (on a pull request,
that of the merge commit GitHub prepares for it), and one later than Valystrum's clock counts as now. A pull
request's scan is recorded under its head branch (`github.head_ref`) and a push run under the pushed branch, so a
pull request's runs and the push runs of its branch are that one branch's scans. Two scans of one branch are taken
in run order, so an older push that finishes last neither reopens nor closes what a newer scan decided, a force-push
back to an older commit is still the newer scan, and a re-run of an old run stays old; the commit's time orders two
scans only when one of them sent no run id. Run ids are compared as numbers whichever CI sent them, so scan each
repository from one CI system: GitHub's run id beside another system's build number orders the branch by whichever
is larger, not by when its commits were made. Rotating the repository's key, or rebinding it to a new name, starts the
order again: the run ids already recorded are set aside, and the next scans are ordered against them by the commit's
time, so a move to another CI system whose numbers start lower is read in order once you rotate the key for it.

The action also names the repository's host and GitHub's own id for it, `repositoryProvider` (`github`) and
`repositoryId` (`github.repository_id`, which a rename keeps), on every scan, with nothing to set. With Valystrum
v0.50.0 and later the scan is filed under the repository's GitHub record, the one the GitHub connector lists, never
another host's record of the same name, so a repository linked to an asset counts the scan and its findings against
that asset. The id only confirms a record that already holds it under that name and never renames one: a renamed
repository is followed once the GitHub connector lists it under its new name, or once you rebind its key
(Troubleshooting, HTTP 401). An earlier Valystrum ignores both fields.

A pull request from a fork is recorded under `<fork owner>/<fork name>:<branch>`, a name no branch of your repository
can have (git refuses a colon in a branch name), so a fork's `main` is never read as your default branch, and two
forks' branches of one name are two branches. The workflow in step 3 does not scan a fork's pull request, though:
GitHub gives a `pull_request` run from a fork none of your repository's secrets, so the job fails with
`webhook-secret is empty`. Skip the job for forks (see Troubleshooting). What a fork brings is read when it reaches your default branch through a push. The fork's name
above applies only to a workflow that gives forks' pull requests the secret.

Once a scan of the default branch has read a finding's file since the finding was raised (found it there, or read
the file whole without it), the default branch decides that finding, so a pull request or an old branch that still
carries a finding fixed on the default branch neither reopens nor holds it. Until then (so also for a finding a
branch raised after the default branch last read its file), every branch whose scan read the file holds its findings
while that branch's latest scan still finds them, and a finding closes only when none does. So a fix closes a
finding when it reaches the default branch; a pull request's own scan that no longer finds it closes it only while
the default branch has not read the file since the finding was raised and no other branch still finds it.

The default branch decides only for the scans that name it. A scan whose request carries no `defaultBranch` is
judged as though the repository had none, even for a file the default branch has read: if its branch still has a
finding the default branch fixed, it reopens it, and it closes a finding only when no branch's latest scan still
finds it. So run v1.2 or later in every workflow that runs this action on the repository (a second workflow or a
commit pin still on v1.1 sends none). The action takes the name from the event's repository, so a run
on an event that carries none (a `schedule` run) sends none either.

Run the job on `push` to the default branch as well as on pull requests (`examples/security-scan.yml` does, for a
default branch named `main`) so the default branch reads each file a push to it changes (a push run diffs against
the commit before the push). Run it on `delete` as well (the example does): when a branch is deleted, the action
tells Valystrum, and scans nothing (deleting a tag runs nothing). The deleted branch then holds none of its findings,
and a scan of it still running, of a commit made before the deletion, changes nothing. A finding no other branch holds
is resolved by the default branch's first scan of a commit made after the deletion, with the note `Resolved by the code
scan of <day>: no branch holds it any more, since the branch that carried it was deleted` (a secret instead asks you
to confirm its rotation, since it was pushed). The default branch's own scan of a merge comes first, so what a merged
branch brought is read there before anything is resolved. The default branch itself is never told deleted. The action
tries up to three times to tell Valystrum, as it does a scan. If Valystrum cannot be told (no answer, or any answer but
200), the job fails (with `fail-on-error: false` it passes with a warning), and the branch keeps holding its findings
until you resolve them or a scan of the default branch reads their files. GitHub tells your repository nothing
when a fork deletes its branch, so a finding only a fork's pull request carried stays open until a scan of the
default branch reads that file, or until you resolve it, as one does on a branch deleted without the `delete`
trigger. The Secrets inventory's rows from CI stay as they are: a secret pushed to a branch was pushed. A finding recorded
before v0.21.0 has no branch on record until a scan finds it again, and until then it closes only when a scan of the
default branch reads its file. The **Dev Pipeline** module says why each pipeline finding is still open: still found
by its branch's latest scan (or found again after it was resolved), still on another branch (naming the branches that
still have it), reopened by a person, no branch on record, not checked again since it was last reported, or a secret
whose rotation you have to confirm.

A renamed or moved file takes its findings along to its new path, a finding you accepted or marked a false positive
included, with your verdict. Git has to report the change as a rename (the `rename from` and `rename to` lines of the
diff): the action asks git for renames over the whole change, before `paths` narrows it, and counts a file as renamed
when at least 30% of it is kept, so a file moved into or out of your `paths`, or moved and largely rewritten, keeps
its findings. A file edited so much that less than 30% of it is kept reads as a deletion and a new file: the new
path's findings are raised afresh, and the old path's close as a deleted file's. A path with any character in it, a
non-ASCII one or a double quote included, is read as it is. The move is made by a scan
of a branch that decides the finding, so once your default branch has read the old file, a pull request that renames
it moves nothing: its scan raises what it still finds
under the new path as new findings. When the change reaches the default branch, the old path's open findings close
as fixed, although the code only moved, and the new ones stay open. Whenever a file's findings do not move, one you
accepted or marked a false positive stays on the old path. If a move fails, the old path's findings stay open where
they were, and the next scan of the repository moves them (the next completed scan on any branch, up to twenty
failed scans' moves at a time, oldest first). If the failed scan could not keep its renames either, nothing is
retried, and the old path's findings stay open until you resolve them.

## Secrets are never echoed

A detected credential is reported as a masked preview (`AKIA••••3456`), never the raw value.
Findings are printed into job logs and public PR comments, so the raw secret is redacted before it
ever leaves the platform. Detections also land in **Data Security → Secrets** in Valystrum, scoped
to this repository and its file, so the same key leaked in two repositories, or in two files of one repository,
stays two findings. Each of those rows also raises a finding of its own in **Findings** ("Exposed secret (…) in
ci:owner/name"), beside the pipeline finding, so a leaked secret shows there twice. When the scan that decides it no
longer finds the secret, both stay open and ask you to confirm the rotation, and you close each.

## What Valystrum keeps

The diff and the changed files themselves are scanned and not kept, with one exception. The scanner writes the files
to a temporary directory in memory and deletes it when the scan ends. When closing what a scan no longer finds fails
(see [What a later scan closes](#what-a-later-scan-closes)), Valystrum keeps what that close needs on the scan record,
encrypted for your organisation: the changed files the action sent, whole (a leaked secret in them included), and the
paths the diff touched. They are deleted once a later completed scan of the repository has run that close again; if
the repository is never scanned again, they are kept for as long as your organisation exists in Valystrum.

Valystrum keeps the scan record: repository, branch, pull request, commit SHA and the commit's time, the CI run's id,
the default branch, whether it passed, each finding (rule id, `file:line`, the rule's message, which a rule can write to name the flagged
expression, and its remediation hint; a secret only as its masked preview), what was checked and the blast radius,
and, when a renamed file's findings could not be moved, the old and new paths until a later scan moves them. It is
kept for as long as your organisation exists in Valystrum. Each finding is also kept as a Finding in the Findings
register (see [What blocks a merge](#what-blocks-a-merge)), handled like any other finding there, with every branch's
latest read of its file (the branch, the commit's time or the arrival, the run's id, and whether the finding was
there), and a leaked secret in Data Security → Secrets as its masked preview, its location and a one-way
fingerprint. On a pull request the commit is the merge commit GitHub prepares for it (`GITHUB_SHA`, and that commit's
time), not your branch's head.

`GET /api/v1/<org>/pipeline/scans/<scan-id>` (with a signed-in session or an auditor API key, on Gold and above)
answers a scan's record with its `committedAt`, `sequence` and `defaultBranch`, each `null` when the action did not
send it (`sequence` also once the repository's key was rotated or rebound after the scan);
`GET /api/v1/<org>/pipeline/scans` lists scans without them. The scan id is the action's `scan-id` output.

## Size limits

The signed body is capped at 2 MB. File contents are capped at **300 files, 512,000 bytes (500 KB)
each and about 1.5 MB in total**, and binary files are never sent. **A file that would go over a cap
is not sent, so its code and IaC are not analysed** (its diff is still read for secrets). That does
not fail the job: the log warns and the job summary names each such file (20 at most, then a count),
so a reviewer sees what went unanalysed. If the payload still exceeds 2 MB with the files, the action
sends it without them: no code analysis and no IaC check run for the whole change, and the job fails
like any scan that did not finish (above), unless `fail-on-error: false`. `paths` shrinks the diff on a very
large PR, not the files sent (see Inputs). The other Terraform files of a changed Terraform file's directory count
against the same caps, after the changed files; a directory one of them did not fit in is not read for IaC findings.

The diff carries every changed file's text, whatever a `.gitattributes` or the runner's diff settings say, and a
deleted file as its header alone. A binary file (a NUL byte in the first 8000 bytes of its committed content, git's
own test) goes after the text files as its printable text (split at NUL bytes and line ends, pieces of three or more
characters kept with their tabs, UTF-16 read without its NUL bytes), up to 64 KB a file and 512 KB and 200 files in all (a file over 8 MB is counted, not read, and a scan that cannot read one fails), headers counted, within the 2 MB the request carries, so a key in it is still found (reported at line 0); a file
cut or left out there is counted in the summary, and the job fails like any scan that did not finish, unless
`fail-on-error: false`. To scan such a change without that opt-out, leave the large binary files out with an exclude
pathspec in `paths` (`:(exclude)*.pdf`, or `. :(exclude)models/`): what it leaves out is not read for secrets either. The lockfiles (`package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`), which Valystrum never reads for secrets, are
left out by their exact name at the end of a path. A key moved into a lockfile, or past a binary file's cut, is not
read in its new place, and its old finding closes as a secret whose rotation Valystrum asks for. A request refused
with HTTP 413 is not scanned at all, the summary says so, and the job fails: a large text file added beside a key
brings that about, so only `fail-on-error: false` lets it pass, and with it such a change.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `webhook-secret is empty` (the job fails whatever `fail-on-error` says) | The workflow could not read `CS_WEBHOOK_SECRET`. Either the secret's name differs from the one in your workflow, or the run is a pull request from a fork or from Dependabot. GitHub gives neither your repository's Actions secrets. Add the secret under Dependabot secrets as well, and skip the job for forks while keeping push runs (`if: github.event_name != 'pull_request' \|\| github.event.pull_request.head.repo.full_name == github.repository`) |
| `No changes to scan` | The diff is empty: nothing changed under `paths`, or the commit is the repository's first |
| `the history needed to find the changed files is missing` | The clone is shallow and the action could not deepen it to reach the base or the commit before, so nothing was checked and the job fails, unless `fail-on-error: false`. Set `fetch-depth: 0` on `actions/checkout` |
| `Base ref '…' is not in this clone; falling back to HEAD~1` | The base commit could not be fetched, so only the last commit was scanned. Set `fetch-depth: 0` |
| Every run fails with ``could not complete the scan (`scan_error`)`` and nothing is checked | The platform's scanner failed after it accepted the request. A wrong organisation slug in `webhook-url` is refused with HTTP 401 instead (below). ``(`unreadable answer`)`` or ``(`errors in the answer`)`` is an answer that was not Valystrum's verdict, a proxy's page for one |
| Code analysis reported as `no_files` | Nothing was sent for code analysis: `send-file-contents` is off, or every changed file was binary or over a size cap (each named in the summary); only secrets were scanned, and the job passes on them. When the payload went over 2 MB with the files, they went without contents and the job fails, unless `fail-on-error: false` |
| Code analysis reported as `not_configured` | The Valystrum instance has no SAST sidecar deployed; only secrets are scanned. When files were sent the job fails, unless `fail-on-error: false` |
| Code analysis reported as `timeout` or `error`, files sent | Opengrep and Trivy run side by side with 20 seconds each, and the platform stops waiting at 25 seconds, so a large change set or a busy scanner reports `timeout`. The error and the summary name the checks that ran (`scanned.checks`), and the job fails, unless `fail-on-error: false` |
| HTTP 401 `Invalid signature: sign with this repository's CI key (POST /pipeline/config creates one).` | One answer for each of these, so it tells nobody which organisations exist or which repositories have a key. The secret in `CS_WEBHOOK_SECRET` is wrong or rotated, or the workflow uses a release before v1.1, which sends the refused `sha256=` form. The organisation slug in `webhook-url` is wrong: copy the URL from **Settings → CI pipeline keys**. Or no active key matches this repository (the organisation-wide key is retired: see **Managing keys** to move off it): step 1 may never have been run for it, or the key may have been revoked. The repository may also have been renamed or transferred, or typed differently in step 1: the key must name `owner/name` exactly as `$GITHUB_REPOSITORY` does, case included. Rebind a renamed repository without rotating its secret: `PATCH /api/v1/<org>/pipeline/config/<keyId>` with `{"repo": "owner/new-name"}`. If the new name ever had a key of its own, revoked or not, the rebind is refused with HTTP 409 (`<new name> already has a CI key. Use that repository's own key, or, if it was revoked, re-issue it with POST /pipeline/config { "repo": "<new name>" }.`): issue that key in step 1 instead (re-issuing a revoked one takes a repository slot again) and put its secret in `CS_WEBHOOK_SECRET`. The rebind moves the repository's findings to the new name, a finding you accepted or marked a false positive included, with your verdict (noted `Moved: the repository <old> is now <new>`), and its scans and its rows in **Data Security → Secrets** with them (a moved row names the new repository as its source but keeps the old name as its `repo`, since its fingerprint was made under it, and its "Exposed secret" finding keeps the old name in its title), so the new name's scans refresh and close them. A finding the new name already has stays where it is. With a key issued for the new name instead, nothing moves: the old name's findings stay open until you resolve them in **Findings** |
| HTTP 401 `Signature timestamp outside the five-minute window` | The runner's clock is off by more than five minutes; the signature is stamped with `date +%s` |
| HTTP 401 `Signature already used` | The same signed request was sent twice; each attempt, retries included, signs afresh, so this only happens on a manual replay |
| HTTP 403 `FeatureLocked` | The organisation is below Gold; pipeline security is a Gold capability |
| HTTP 403 `Organization is suspended. Contact your administrator.` | Your organisation is suspended in Valystrum, so its scans and branch deletions are refused until it is reinstated. The job fails on it, unless `fail-on-error: false` |
| HTTP 413 | The request is over 2 MB even without file contents (the diff travels base64-encoded, so about 1.5 MB of raw diff); narrow it with `paths`. Nothing was scanned, and the job fails, unless `fail-on-error: false` (see Size limits) |
| HTTP 429 | More than 60 scans a minute for the organisation, counted only once a request's signature checks out, or more than 300 requests a minute from one address, signed or not (runners behind one NAT share an address). The action retries (see Known issues) |

**Known issues.** The action tries up to three times when there is no answer or the answer is 408,
429 or a 5xx, waiting up to 120 seconds for each attempt. A retry after a timeout or a 5xx that came
after the platform had started the scan runs it a second time, and you see two scans for one
commit. Valystrum looks for its comment among the pull request's first 100 comments: on a pull request that already
had 100 comments or more when Valystrum first commented, each run posts a new comment instead of updating the old one.

## Releases and pinning

Each release is a tag of this repository, listed in [CHANGELOG.md](CHANGELOG.md), and `@v2` moves to the newest v2
release (`@v1` stays on v1.2). Pin by commit SHA rather than `@v2` if you need the action itself (what it sends and how it reads the
answer) to stay the same across runs. The rule set lives on the Valystrum side and changes when Valystrum moves its pin
and rebuilds the scanner image: pinning this action does not pin the rules.

The action signs `"<unix seconds>.<body>"` with HMAC-SHA256 and sends `X-CS-Signature: t=<seconds>,v1=<hex>`; the
platform accepts a stamp within five minutes, once, so every attempt, retries included, is signed afresh. The earlier
`sha256=<hex>` form (body only, no stamp) has been refused with HTTP 401 `Invalid signature` since 2026-09-28, so a
workflow pinned by commit SHA to a release before v1.1 fails: use `@v2`.

### Upgrading from v1.2

A workflow pinned to v1.2 (its tag or its commit SHA) still works against Valystrum, with these differences:

- It sends only the changed files, without the rest of a changed Terraform file's directory or its list. With
  Valystrum v0.27.0 and later its scans therefore close no Terraform finding, since no Terraform file counts as read;
  they still gate the change on what they find.
- It does not handle `delete`. On a `delete` run it scans your default branch's latest commit instead of telling
  Valystrum the branch is gone, so a finding only that branch carried stays open until a scan of the default branch
  reads its file, or until you resolve it.
- It finds renames at git's default 50% similarity and, when you set `paths`, only inside them. A file moved into or out
  of `paths`, or moved and largely rewritten, reads as a deletion and a new file: the new path's findings are raised afresh, and a verdict
  you gave stays on the old path.
- A changed file whose path holds a non-ASCII character, a double quote, a backslash or a control character is scanned
  for secrets in the diff, but its contents are not sent, so code analysis and the IaC checks do not read it.
- It sends a fork's pull request under the fork's plain branch name, so in a workflow that gives forks' pull requests
  the secret, a fork's `main` counts as your default branch and its scan decides your default branch's findings.
- `fail-on-error` is off by default: a scan that did not run or did not finish (a request over 2 MB, an outage)
  passes with a warning, so a change nobody checked goes through. Set `fail-on-error: true` on it, or move to `@v2`.
- A change whose lines Valystrum could not all read for secrets (a file of the diff it could not read) passes, and with
  nothing to scan `passed` reads `'true'`. Its annotations state a code finding as the rule's message, without
  "Possible:" or Valystrum's raise to critical.

### Upgrading from v1.1

A workflow pinned to v1.1 (its tag or its commit SHA) still works against Valystrum, with the differences of v1.2 above
and these:

- `fail-on-error: true` fails the job only on a non-200 answer. An answer carrying `error` reads as a clean pass with
  no warning, and an answer that is not JSON (a proxy's error page) fails the job whatever `fail-on-error` says.
- Its job summary says "Scanned the diff for secrets and IaC" on every scan whose code analysis did not finish, and it
  neither warns nor reads which checks ran (`scanned.checks`).
- It sends none of `sequence`, `committedAt` and `defaultBranch`. Valystrum then orders a branch's scans by when each
  request arrives, so an older push whose request arrives last counts as the newer scan, and no branch decides over
  another: a finding stays open while any branch's latest scan still finds it, and closes only when no branch that
  read its file still does. A finding recorded before Valystrum v0.21.0 that no scan has found since is never closed by
  a v1.1 scan: resolve those in Valystrum, or move to `@v2`.
- When a branch moves from v1.1 to v1.2 or later, its scans are compared by time until both scans in a comparison carry
  a run id: a v1.1 scan by when its request arrived, a later release's scan by its commit's time. A commit made before the branch's last
  v1.1 scan arrived (pushed later, say) counts as the older scan and decides nothing for the files that scan read; the
  branch's next scan of a newer commit decides them.
- A clone that holds only the commit built and cannot fetch its history fails the job with a git error, where v1.2
  reports `No changes to scan`.
