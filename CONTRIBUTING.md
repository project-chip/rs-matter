# Contributing to rs-matter

Want to contribute? Great! First, read this page (including the small print at
the end). By submitting a pull request, you represent that you have the right to
license your contribution to the Connectivity Standards Alliance and the
community, and agree by submitting the patch that your contributions are
licensed under the [Apache 2.0 license](./LICENSE). Before submitting the pull
request, please make sure you have tested your changes and that they follow the
project guidelines for contributing code.

# Contributing as an Open Source Contributor

As an open source contributor you can report bugs and request features in the
[Issue Tracker](https://github.com/project-chip/rs-matter/issues), as well
as contribute bug fixes and features that do not impact Matter specification as
a pull request. For example: ports of Matter to add APIs to alternative
programming languages (e.g. Java, JS), hardware ports, or an optimized
implementation of existing functionality. For features that impact the
specification, please join Matter work group within the Connectivity Standards
Alliance. The requirements to become an open source contributor of the
[rs-matter Repository](https://github.com/project-chip/rs-matter) are:

-   Agree to the [Code of Conduct](./CODE_OF_CONDUCT.md)
-   Agree to the [License](./LICENSE)
-   Have signed the
    [Matter Working Group CLA](https://gist.github.com/clapre/65aa9fc63981da765039e0bb7e8701be)

# Contributing as a Connectivity Standards Alliance Matter Working Group Member

As a participant of the Connectivity Standards Alliance Matter Working Group,
you can attend Working Group meetings, propose changes to the Matter
specification, and contribute code for approved updates to the specification.
The requirements to become a member of the
[Matter Repository](https://github.com/project-chip/connectedhomeip) are:

-   Must be a [Participant member](http://www.zigbeealliance.org/join) or higher
    of the Connectivity Standards Alliance
-   Must be a Matter Working Group member
-   Have signed the Alliance Matter Working Group CLA
-   Have approval from your company's official approver

# Signing the CLA

To sign the CLA, open <https://cla-assistant.io/project-chip/rs-matter>, sign
in with your GitHub account, and accept the agreement. You only need to do this
once.

If you open a pull request before signing, a bot (CLA assistant) adds a comment
to it with the same link, and the `license/cla` check of the pull request stays
pending until you sign. We can only merge a pull request after everyone who
authored commits in it has signed.

# Questions, bugs and feature requests

-   For questions, please use
    [GitHub Discussions](https://github.com/project-chip/rs-matter/discussions).
-   To report a bug, open an
    [issue](https://github.com/project-chip/rs-matter/issues/new). Please
    include the `rs-matter` version or commit, the crates and features you use,
    the platform (host OS or MCU), the steps to reproduce the problem, and the
    logs. If the problem shows up only with a particular controller (for
    example `chip-tool`, Google Home or Apple Home), please say which one.
-   Please do not report security vulnerabilities in public issues. Follow
    [SECURITY.md](./SECURITY.md) instead.
-   For a larger feature or change, please open an issue or a discussion before
    you start, so that we can agree on the approach first. Small changes can go
    directly to a pull request.

# Setting up

`rs-matter` builds with the stable Rust toolchain. Fork the repository on
GitHub, then clone your fork and create a branch for your change:

```sh
git clone git@github.com:<username>/rs-matter.git
cd rs-matter
git remote add upstream https://github.com/project-chip/rs-matter.git
git checkout -b <branch-name>
```

To bring your branch up to date with `main` later:

```sh
git fetch upstream
git rebase upstream/main
```

The [README](./README.md#build) explains how to build the library and the
examples, including the choice of the mDNS backend. If you use Nix,
`nix develop` gives you a shell with a pinned Rust toolchain (see
[Nix support](./README.md#nix-support)).

# Making changes

-   Please keep each pull request to one topic. Smaller pull requests are easier
    to review and are merged sooner.
-   `rs-matter` runs on microcontrollers. The library crates must build for
    `no_std` targets, without `alloc`. Please avoid heap allocations, and avoid
    large buffers on the stack and inside futures.
-   Flash and RAM size matter too. On every pull request, a bot posts how the
    size of a few reference firmwares changed. Please look at it, and explain a
    large increase in the pull request.
-   When you implement behavior from the Matter specification, follow the
    specification. Where the specification is unclear, the
    [C++ SDK](https://github.com/project-chip/connectedhomeip) shows how other
    implementations behave.
-   [Matter Clusters - Implementation, Usage and Support](./docs/Matter_clusters-Implementation_usage_and_support.md)
    describes how clusters are implemented.
-   [Errors in rs-matter](./docs/errors.md) describes which error to return, and
    when two errors convert into each other.
-   Please add tests for bug fixes and new features where possible, as unit
    tests next to the code or in the `tests` directory of the crate. Device
    behavior can also be covered by the C++ SDK tests that `cargo xtask itest`
    runs (see [tests/README.md](./tests/README.md)).
-   Please document public items with doc comments.
-   For changes that users of the crates will notice, add a short entry at the
    top of the `[Unreleased]` section of [CHANGELOG.md](./CHANGELOG.md), with
    the pull request number. Start it with `Fix:`, `New:` or `Breaking:` where
    that applies.
-   New Rust source files need the Apache 2.0 license header.
    `cargo xtask copyright write` adds it, and updates the years in the existing
    headers. It uses the git history, so run it after committing your changes.

# Checks to run before opening a pull request

CI runs the following on every pull request. Running them locally first saves
a round trip:

```sh
cargo fmt -- --check
cargo clippy --no-deps --all-targets -- -Dwarnings
cargo test -- --test-threads 1
cargo xtask copyright
```

`xtask` is not part of the workspace. If you changed it, also run
`cargo fmt -- --check` and `cargo clippy --no-deps -- -Dwarnings` inside the
`xtask` directory.

CI also runs the integration tests from the C++ SDK on every pull request.
Running them locally is optional:

```sh
cargo xtask itest
```

They do not run on Windows, because the C++ SDK does not build there. CI runs
them on Linux. The first run downloads and builds parts of the C++ SDK, which
takes a while. If you do not run them locally, please check the results
of the "ChipTool Integration Tests" checks on your pull request, especially if
you changed the transport, the secure channel, the Interaction Model, the data
model or commissioning.

CI also builds many feature combinations and embedded targets, builds on
Windows, runs the fuzz targets (see [fuzz/README.md](./fuzz/README.md)), and
measures code coverage. If a check fails and the reason is not clear, please
ask in the pull request.

# Review and merging

-   Open the pull request against `main`. In the description, explain what the
    change does and why, how you tested it, and which issue it fixes, if any.
-   Pull requests are squash-merged, so the title of the pull request becomes
    the commit title on `main`. Please make it describe the change.
-   To address review comments, push more commits to the same branch. You do not
    need to squash them.
-   A pull request can be merged when it has an approving review from a
    maintainer, all review conversations are resolved, CI passes and the CLA is
    signed. A maintainer then merges it.
