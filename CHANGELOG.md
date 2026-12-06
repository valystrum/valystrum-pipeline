# Changelog

Each release is a tag of this repository, and `v2` moves to the newest v2 release (`v1` stays on v1.2). Use `@v2` to
get fixes as they ship, or a release tag or its commit SHA to stay on one.


## v2.0.0 (2026-12-06)

For Valystrum v0.22.0 and later.

- `fail-on-error` is on by default (it was off): a scan that did not run or did not finish now fails the job. That is
  a request Valystrum refused (HTTP 413 over 2 MB included), no answer or a timeout, a 5xx after three attempts, an
  answer that says the scan could not be completed or cannot be read, a code and IaC scanner that did not finish the
  files sent, and a change whose lines Valystrum could not all read for secrets (a file of the diff it could not read,
  `scanned.filesUnread`, or a binary file read only in part or not at all). The error says what happened, that nothing
  (or not everything) was checked, and how to opt out: `fail-on-error: false` lets such a job pass with a warning,
  accepting that a change nobody checked goes through. A branch deletion Valystrum could not be told of fails the job
  the same way. A missing `webhook-secret` fails as before, and a change with nothing to scan passes as before, its
  outputs `passed` and `checked` now `'false'`: nothing was checked.
- The annotations state a code (SAST) finding as Valystrum's register titles it, "Possible:" before the rule's message,
  and say when Valystrum raised it to critical.
- A 200 that is not one JSON object carrying a verdict (a proxy's page, a body without a boolean `passed` and a list
  of `findings`, one that lists `errors`), a code and IaC scanner status other than `ok` for the files sent, and
  changed files that took the request over 2 MB and so went without their contents now count as a scan that did not
  finish. A file left out on its own (over 512,000 bytes, past 300 files or about 1.5 MB of contents) does not fail
  the job, but the log and the job summary name it: its code and IaC are not analysed. The outputs `passed` and the
  new `checked` read `'false'` whenever the scan did not run or finish, whatever `fail-on-error` says. A branch
  deletion answered by anything but Valystrum's answer counts as not told.
- A scan whose code scanner was busy or timed out goes again, whole, at most three tries 15 to 25 seconds apart
  (each a scan of its own in Valystrum); a timeout on the third still fails the job. A clone whose history is cut
  off, so that no diff shows the change, now fails the job (use `fetch-depth: 0` on `actions/checkout`) where it passed as "No changes to
  scan"; a repository's first commit still passes. The outputs read false until a scan finishes, whatever way the
  job ends. A file is measured as it is sent, in UTF-8, against the 512,000-byte cap. A refused request's answer
  reaches the log as one line, so it cannot issue a log command.
- With Valystrum v0.40.0 and later, a secret its line declares a test fixture (`valystrum:fixture-secret <reason>`,
  see the README) no longer fails the job, and the job summary says how many the change declared.
  The diff is written in the one format Valystrum reads, with git's `a/` and `b/` prefixes whatever `diff.noprefix` or
  `diff.mnemonicPrefix` say (either skipped the whole scan), no colour, no external diff tool and no text conversion.
  A file git takes for binary only by a `.gitattributes` in the change (`-diff`, `binary`), a diff driver or the
  runner's `core.bigFileThreshold` is written again with `--text`, so no added line hides behind "Binary files
  differ". A binary file (a NUL byte in the first 8000 bytes of its committed content, git's own test) goes after the
  text files as its printable text, tabs and UTF-16 included, up to 64 KB a file and 512 KB and 200 files in all (a file over 8 MB is counted, not read, and a scan that cannot read one fails), its
  header counted, so a key in it is read, at line 0, and images and documents do not take the request over 2 MB; a
  file cut or left out there is counted in the summary. The lockfiles, which Valystrum never reads for secrets, are
  left out by their exact name at the end of a path, so a file under a directory of that name is read. A deleted file
  goes as its header alone, and paths are named from the repository's top whatever `diff.relative` says. A file name
  or a message in a finding no longer starts a log command, carries control or bidi characters, or breaks the
  summary's table, and the summary says when the request was over 2 MB and how many files of the diff Valystrum could
  not read. A copy of this script from before this release keeps the older behaviour until it is replaced.
- A change to one Terraform file also sends every other Terraform file of its directory (`*.tf`, `*.tf.json`,
  `*.tfvars`, `*.tfvars.json`), after the changed files and within the same caps, with the directory's file list.
  With Valystrum v0.27.0 and later, a Terraform finding closes only when its whole directory was read: a module sent
  in part no longer closes a finding it could not evaluate. A scan from an earlier release of this integration
  closes no Terraform finding, so update it.
- Runs on `delete`: when a branch is deleted the action tells Valystrum and scans nothing, so a finding only that
  branch carried no longer stays open (the default branch's next scan resolves it). The example adds the trigger.
- Renames are found over the whole change before `paths` narrows it, and a file counts as renamed when at least 30% of
  it is kept: a file moved into or out of `paths`, or moved and largely rewritten, keeps its findings and your verdicts.
- A file whose path holds a non-ASCII character, a double quote, a backslash or a control character is scanned and
  sent like any other; before, it was read by nothing.
- A pull request from a fork is sent as `<fork owner>/<fork name>:<branch>`, so a fork's `main` never counts as your
  default branch.
- With Valystrum v0.22.0 and later, a finding marked accepted risk or false positive in Valystrum no longer fails
  the job, and one silenced inline (`nosemgrep`, `trivy:ignore:<check>`) is reported as suppressed, does not fail it,
  and is recorded in Valystrum as an accepted risk naming the file, line and commit (README, What blocks a merge).
- The secret check also finds Azure storage account keys, Service Bus and Event Hubs shared access keys, SAS tokens and
  Azure DevOps personal access tokens, and a suspended organisation's scans are refused with 403 (Valystrum v0.22.0).
- A scan's answer no longer carries the id of the resource its blast radius matched, and its failing controls are
  only those linked to that resource (Valystrum v0.22.0).
- The scan names the repository's host and GitHub's own id for it (`repositoryProvider: github`, and `repositoryId`
  from `github.repository_id`, which a rename keeps). With Valystrum v0.50.0 and later the scan is filed under the
  repository's GitHub record, never another host's record of the same name; the id only confirms a record that already
  holds it under that name, and never renames one. An earlier Valystrum ignores both.
- The `github-token` input reaches the request through the step's environment, never as an argument on a command
  line another process on the runner could read.

## v1.2 (2026-10-29)

For Valystrum v0.21.0 and later.

- `fail-on-error: true` also fails the job when Valystrum answers that it could not complete the scan (an `error` in
  its answer), when the answer cannot be read (a proxy's error page, an empty body), and when its code and IaC scanner
  did not finish the files sent. Left `false` (the default), each of these passes with a warning that says what was
  not checked. In v1.1 an answer carrying `error` read as a clean pass, and an unreadable answer failed the job
  whatever `fail-on-error` said.
- The job summary says what was checked: without the changed files' contents only secrets are scanned, since code
  analysis and the IaC checks need whole files.
- Sends the run's id, the commit's time and the repository's default branch, so Valystrum orders a branch's scans as
  GitHub ran them, and a scan of the default branch decides the findings of the files it read. A finding Valystrum
  recorded before v0.21.0 is closed only by a scan that sends these.
- A clone that holds only the commit built and cannot fetch its history no longer fails the job with a git error: it
  reports "No changes to scan" and passes.
- The example pins `actions/checkout` v7.0.1 by commit.

## v1.1 (2026-09-28)

- The stamped signature, `X-CS-Signature: t=<unix seconds>,v1=<HMAC-SHA256 over "<t>.<body>">`, signed again on
  every retry. Valystrum has refused the earlier `sha256=` form since 2026-09-28, so a release before v1.1 fails.
- Licensed under the Apache License 2.0.

## v1

The first release: secrets, code analysis (SAST) and IaC checks on a pull request's changed files, with the merge
blocked on a critical or high finding.
