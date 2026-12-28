# Source and attribution notice

SourceLedger ([ohhyeongeun/sourceledger](https://github.com/ohhyeongeun/sourceledger)), the CSV audit feature, and the ACH worksheet are independent implementations built on this repository and its MIT-licensed source code.

The schedule and coordinate-consistency use cases were informed by the problem description in [Chika1472/graduation-project issue #4](https://github.com/Chika1472/graduation-project/issues/4), which reports address/district mismatches and gives KOPIS schedule-format examples. This issue is cited as a requirements example only. The referenced repository's license has not been confirmed; no code, data, or model files from that repository are copied, bundled, or used by this implementation.

The evidence-to-claim traceability idea for the ACH worksheet was informed by Chika1472's [Writing-validation README, pinned revision `0271f88b53a7aee138be6952686ab371f280ad11`, line 26](https://github.com/Chika1472/Writing-validation/blob/0271f88b53a7aee138be6952686ab371f280ad11/README.md#L26), which describes an “exact-span evidence ledger와 score-preserving final rationale fallback”. This is a conceptual reference only. The GitHub API reports no license for that repository (`license: null`); no code, data, or model files are copied, bundled, or used. The ACH feature is independently implemented in SourceLedger.

The ACH workflow's analyst-entered hypothesis matrix and attention to disconfirming evidence were informed by the CIA Center for the Study of Intelligence, [“A Tradecraft Primer: Structured Analytic Techniques for Improving Intelligence Analysis”](https://www.cia.gov/resources/csi/static/Tradecraft-Primer-apr09.pdf). Its public discussion informs the worksheet's structure and limitations; the tool does not determine an answer or compute probabilities.

The worksheet's emphasis on source quality and credibility, uncertainty, assumptions, alternatives, and logical argumentation is informed by [ODNI Intelligence Community Directive 203 (ICD 203)](https://www.intelligence.gov/assets/documents/intelligence-community-directives/ICD_203.pdf). ICD 203 is cited as a public reference only. SourceLedger does not claim certification, endorsement, or official compliance with ICD 203 or any government standard.

No external boundary dataset is included. Coordinate checks use only a GeoJSON boundary file explicitly supplied by the operator. Any source URL and license or usage terms recorded in an audit report are values supplied by the operator and are not independently verified.
