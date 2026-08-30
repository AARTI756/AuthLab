# AUTHLAB — Compliance Assessment Tasks List

## Task 1 — Framework Policy Comparison
- [x] Backend: central `FRAMEWORK_POLICY_GUIDANCE` metadata structure.
- [x] Backend: endpoints `GET /api/compliance/framework-comparison` & `POST /api/compliance/compare-policy-matrix`.
- [x] Frontend: User-facing "Framework Comparison" tab.
- [x] Frontend: Interactive compare policy simulator.
- [x] Verification: `TestFrameworkComparison` regression suite.

## Task 2 — Active Directory Password Policy Assessment
- [x] Backend: central `AD_POLICY_BASELINES` values and logic.
- [x] Backend: endpoints `GET /api/compliance/ad-policy-baselines` & `POST /api/compliance/assess-ad-policy`.
- [x] Frontend: User-facing "Active Directory Policy" tab.
- [x] Frontend: Interactive AD assessment form, alignment matrix, and remediation guidelines.
- [x] Verification: `TestADPolicyAssessment` suite + conditional rules validation.

## Task 3 — AWS IAM Password Policy Assessment
- [x] Backend: central `AWS_IAM_POLICY_BASELINES` config structure.
- [x] Backend: endpoint `POST /api/compliance/assess-aws-iam-policy`.
- [x] Frontend: User-facing "AWS IAM Policy" sub-panel and form with 7 IAM parameters.
- [x] Frontend: Interactive results rendering and compliance matrix.
- [x] Verification: `TestAWSIAMPolicyAssessment` suite.

## Task 4 — PCI DSS Security Knowledge Quiz
- [x] Backend: central `PCI_DSS_KNOWLEDGE_QUESTIONS` quiz database verified against PCI DSS v3.2.1.
- [x] Backend: endpoints `GET /api/learn/pci-dss-quiz` (secure, hides answers) and `POST /api/learn/pci-dss-quiz/submit` (grades/validates submission).
- [x] Frontend: Interactive 12-question multiple-choice quiz in the "PCI DSS Quiz" tab.
- [x] Frontend: Results breakdown with correct/user answers, references, and explanations.
- [x] Frontend: Collapsible Quick Reference answer key panel.
- [x] Verification: `TestPCIDSSKnowledgeQuiz` suite.
