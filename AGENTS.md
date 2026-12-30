# Working on aws

`aws` is an Odin library, imported as `shared:aws`, that signs and sends S3 and SES requests and resolves AWS credentials. `README.md` lists what it offers, and `docs/api.md` holds the API contracts. Every task is a command of `cmd/tasks`, an Odin program that `task` builds to `build/tasks`.

## Prerequisites

- The Odin fork at `~/dev/oss/Odin`. Check: `odin version`. `ODIN_COMMIT` records the fork commit the suites are tested with; `task deps` reports drift from the pins.
- `git` and network access the first time a lock is used: the tasks fetch the packages pinned in `.krs/packages.json` (`async`, `surf`) at their recorded commits, check them against the recorded hashes and keep them in `build/shared/<SHA-256 of the lock>/`. `krs` changes the pins: `krs update <pkg>@<tag>`. Check: `task deps`.
- `openssl` on `PATH`: `cmd/tasks/signatures.odin` runs `openssl dgst` to check SigV4 signatures independently. Check: `openssl version`.
- For the sanitized tasks (`test:credentials`, `test:loopback`, `test:native-errors`, `test:ses-http2`), a clang whose major version equals Odin's LLVM backend. Check: `odin report | grep LLVM`, then install `llvm@<N>`. `sanitizer_clang_select` in `cmd/tasks/common.odin` looks in `/opt/homebrew/opt/llvm@<N>/bin/clang`, `/usr/local/opt/llvm@<N>/bin/clang` and `/usr/lib/llvm-<N>/bin/clang`. If neither a versioned clang nor the system clang matches the `Backend: LLVM` major and no `ODIN_CLANG_PATH` is set, the task stops with `need clang <N>`.
- CI (`.github/workflows/check.yml`) runs `task check` on Ubuntu and macOS for pushes to `main` and `develop` and for pull requests. It builds the Odin fork at `ODIN_COMMIT` and krs v0.3.1, installs LLVM of that compiler's major, and sets `AWS_TASK_TIMEOUT_SCALE` to 3. No secrets and no AWS access. The job limit is 30 minutes.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `ODIN` | `odin` | the compiler |
| `WEBTOOLS_SHARED` | unset: the pinned collection | another collection to take the dependencies from, such as `~/dev/oss/Odin/shared` to build against live checkouts; `task deps` reports how it differs from the pins |
| `AWS_TASKS_CACHE` | `build/shared` in the checkout | where pinned collections are kept, one directory per lock; safe to delete. The pre-push hook sets it to the checkout's directory for the copy it tests |
| `ODIN_CLANG_PATH` | picked by `sanitizer_clang_select` | linker clang for sanitized builds; used as is when already set |
| `AWS_TASK_TIMEOUT_SCALE` | `1` | positive integer multiplier for the 120 s child deadlines `BUILD_TIMEOUT` and `RUN_TIMEOUT` |

The library itself reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_CREDENTIAL_EXPIRATION`, `AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`, `HOME`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_EC2_METADATA_DISABLED` (exactly `true` disables IMDS), and in `load_s3_config` `AWS_S3_BUCKET`, `AWS_REGION` and `AWS_DEFAULT_REGION`. `AWS_CONTAINER_CREDENTIALS_FULL_URI` and `AWS_WEB_IDENTITY_TOKEN_FILE` are refused.

## Commands

Run `task --list` for the current set.

- `task check`: type-check and run every offline test.
- `task check:fast`: tidy, then type-check and run the unit tests; the inner loop before `task check`.
- `task tidy`: check procedure length, line length and banned patterns under
  `src/`, `cmd/` and `tests/`. `task check` and `task check:fast` run it before
  compiling. `PROC_LINES_MAX_SRC` and `PROC_LINES_MAX_CMD` are the longest
  procedure in each tree and only go down.
- `task hooks:install`: run `task check` on each pushed commit (sets `core.hooksPath`).
- `task build`: type-check the library with vet and warnings as errors.
- `task test`: run the Odin suites. The fast loop is `task test -- --package unit`; `-- --package unit/tasks` runs the task runner's tests; `task test -- -- -define:ODIN_TEST_NAMES=aws.<test_name>` runs one test.
- `task fuzz`: run the fuzz suite. With no `--seed`, the seed comes from the clock and is printed first. `--rounds` replaces each test's own count. A failure prints `reproduce: task fuzz -- --seed N`.
- `task test:layout`: check the test layout rule only.
- `task test:signatures`: recompute the reference SigV4 signatures with OpenSSL.
- `task test:consumer`: build and run a consumer that vendors the library.
- `task test:credentials`, `task test:loopback`, `task test:native-errors`: sanitized runs against fixtures and an owned TLS peer.
- `task test:ses-http2`: sanitized SES sends with the default executor against an owned TLS server that speaks HTTP/2 only, as SES endpoints do.
- `task deps`: fetch the pinned collection if this lock is new, and compare the collection in use with the pins in `.krs/packages.json`.
- `task deps:install`: fetch the pinned collection into `build/shared`; does nothing when this lock's collection is already there.
- `task odin:pin`: record the current fork commit in `ODIN_COMMIT`.
- `task qualify -- <command> --state-dir <dir>`: live AWS qualification (see below).
- `task qualify:probe`: build the live qualification probe into `build/probe`.
- `task version`: show the last release and the version that merging `develop` into `main` would publish.

## Output

`task check`, `task test`, `task fuzz` and each of check's steps report by section: setup, unit, integration, conformance, fuzz, stress, qualification and e2e. On a terminal a live view shows the running step with a spinner, its timer and what it is doing, and every test running longer than 2 s with its own timer; elsewhere (CI, a pipe) each finished step prints one line, and anything still running is named every 30 s. A step's whole output goes to `build/test-output/<section>-<step>.log`, replaced on each run; a failed step prints its failed tests, the end of its log and the log's path, and a timeout names the tests still running. The runner's messages go through `say`, `note` and `fail` in `cmd/tasks/report.odin`, and a program run by a step reports what it is doing with `progress: <text>` lines on stdout.

## Tests

`task test` exits 2 before compiling when the layout rule is violated: every `src/<file>.odin` needs `tests/unit/<file>_test.odin`, every `cmd/<name>/<file>.odin` needs `tests/unit/<name>/<file>_test.odin`, and every unit test file must name an existing source file. Helpers go in `tests/support/<name>/`.

- `tests/unit/`: one `<file>_test.odin` per source file.
- `tests/integration/`: a program end to end through real files and processes.
- `tests/conformance/`: agreement with an independent implementation (botocore reference signatures).
- `tests/fuzz/`: generated inputs against every parser and check.
- `tests/stress/`: concurrency under load.
- `tests/e2e/`: programs the e2e tasks build and run.
- `tests/qualification/`: the probes used against real AWS, and their own tests.
- `tests/support/<name>/`: helpers compiled into every suite of that package.

Every behavior change needs a test. When a documented limit changes, update `docs/api.md`, `README.md` and `documented_limits_are_the_real_ones` (`tests/unit/s3_test.odin`) together.

## Comments

Write no comments, of any kind, in the code, the build files or the workflows. Names, structure and assertions explain the code, and a commit message carries the why.

## Commits and releases

- Commit subjects follow Conventional Commits, and `!` marks a breaking change. The subjects choose the version.
- The version comes from the subjects since the last `vX.Y.Z` tag: `type!:` or a `BREAKING CHANGE:` footer is major, `feat:` is minor, anything else is patch. The largest change wins. Before v1 a breaking change bumps the minor version; v1.0.0 is cut by changing that rule in `.github/workflows/release.yml` and `cmd/tasks/release.odin`.
- Pushing to `develop` publishes nothing. A release is one pull request from `develop` into `main`, merged with a merge commit (a squash or rebase discards the subjects that choose the version). Never tag by hand. Merging the pull request is what makes `main` the commit to publish, and **Release aws** (`.github/workflows/release.yml`) is started with a workflow dispatch on `main`. A closed pull request can also start it; the dispatch is the step that does not depend on that event arriving. Consumers pin with `krs update aws@<tag>`.
- Merging into `main` publishes a version that consumers pin, so do it only when a release was asked for. Before opening the pull request, run `task version` on `develop` and fix the subjects if it is not the version you intend; rerun the live qualification when the release changes how requests are sent. Then:

  ```sh
  gh pr create --base main --head develop --title "Release vX.Y.Z: <summary>"
  gh pr merge <number> --merge
  git fetch origin main
  merge_sha=$(git rev-parse origin/main)
  gh workflow run "Release aws" --ref main
  sleep 10   # let GitHub queue that dispatch, then watch that run
  run_id=$(gh run list --workflow release.yml --limit 10 --json databaseId,headSha,event | jq --arg sha "$merge_sha" -r 'first(.[] | select(.event == "workflow_dispatch" and .headSha == $sha) | .databaseId) // empty')
  test -n "$run_id"
  gh run watch "$run_id" --exit-status
  gh release list --limit 1            # aws vX.Y.Z, Latest
  git fetch origin --tags
  git switch develop && git merge --ff-only origin/main && git push origin develop
  ```

  The last line brings the tagged merge commit back into `develop`; without it `task version` keeps counting from the previous release. Rerun **Release aws** only when a run for this merge exists and failed. If no run exists, start it with `gh workflow run "Release aws" --ref main` as above. A later merge still publishes every commit a failed run left unpublished. Do not tag by hand and do not run `gh release create` yourself.
- Commits, tags, pull request descriptions and repository files carry no co-author trailer and no attribution to the tools that helped write them.

## Live qualification

`cmd/qualify` runs against real AWS, and only with `--live`. Everything else is offline.

```
task qualify -- {plan,run,reconcile,cleanup,send,status} --state-dir DIR
    [--resource-plan FILE] [--binary FILE] [--aws-cli FILE]
    [--allow-write] [--ses-sender ADDRESS] [--ses-identity-verified] [--live]
```

`--state-dir` is an absolute path; the runner creates a missing directory mode `0700`, and a directory you create must already be mode `0700` and owned by you.

`task qualify:probe` builds `build/probe`, the binary that `--binary` takes (an absolute path).

The runner launches the native probe in `tests/qualification/probe/`. It never replays a mutation whose outcome is unknown (`phase_permitted` in `cmd/qualify/runner.odin`). The resource plan is a document with `schema`, `phase` set to `READY`, `bucket` (`webtools-qualification-<suffix>`), `region`, `prefix` (`qualification/<32 hex>/`), `profile` or `credential_source` with `expected_role_arn`, `expected_account` (`<account-id>`), `public_access_block_verified` set to true, and `encryption` set to `AES256`. Keep real account ids, ARNs and bucket names out of the repository: put `--state-dir` and the resource plan outside the checkout, and never commit qualification state, receipts or evidence. Summarise a result worth keeping with placeholder values. The procedure is in `docs/qualification.md`; `docs/qualification.example.json` is a resource plan with placeholder values.
