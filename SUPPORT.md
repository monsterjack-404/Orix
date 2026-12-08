# Support

ORIX is an independent, early-stage open-source project. Support is best-effort and is handled in public GitHub issues so that answers can help other users.

## Choose the right channel

- **How-to and setup questions:** open an issue with the [Question template](https://github.com/monsterjack-404/Orix/issues/new?template=question.yml).
- **Reproducible defects:** use the [Bug report template](https://github.com/monsterjack-404/Orix/issues/new?template=bug_report.yml). Include the exact ORIX version or commit, Node.js version, operating system, command, expected behavior and actual behavior.
- **New capabilities:** use the [Feature request template](https://github.com/monsterjack-404/Orix/issues/new?template=feature_request.yml). Explain the problem and the observable behavior you need.
- **Security vulnerabilities:** follow [SECURITY.md](SECURITY.md) and use GitHub's private vulnerability reporting. Do not publish an exploitable detail before a fix is available.

## Before opening an issue

1. Check the [README](README.md), [CLI guide](docs/CLI.md), [capability matrix](docs/CAPABILITY_MATRIX.md) and format-specific documentation.
2. Record `node --version` and the ORIX version or commit SHA.
3. From a clean checkout, try `npm ci`, `npm run check` and `npm test` when practical.
4. Share a minimal, reproducible command and sanitized output. State what you already tried.

## Protect sensitive data

Do not upload credentials, API keys, personal data, proprietary binaries, private target information or customer data. Prefer a synthetic fixture, a small non-sensitive reproducer or a SHA-256 digest plus a description of the relevant structure. Review reports before sharing them: metadata such as file paths, URLs and IP addresses can still be sensitive.

## Support expectations

There is no service-level agreement (SLA), guaranteed response time or promise of private support. Maintainers prioritize reproducible defects, security issues reported privately, focused pull requests and work that fits ORIX's documented scope. A missing response does not mean a report was accepted or verified.

For contribution guidance, see [CONTRIBUTING.md](CONTRIBUTING.md). For project boundaries and known limitations, start with the [capability matrix](docs/CAPABILITY_MATRIX.md) and [security model](docs/SECURITY_MODEL.md).
