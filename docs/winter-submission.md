# SENTINELX WinterShield · Winter Hacks

## Short writeup

A relief coordinator at the fictional HopeWinter Foundation has a blanket distribution on December 23. A payout is waiting for review. Delays could leave less time to order supplies. The coordinator needs to know which payment to check and why it matters.

WinterShield combines security events, financial anomalies and shared relationships into an evidence-backed lead investigation. The coordinator can check a flagged payout against a supplier invoice, compare its purchasing power with the campaign plan, and record a simulated analyst decision. The demo's USD 1,200 potential exposure equals the estimated price of 60 blankets at USD 20 each. That comparison illustrates scale. It establishes no loss or delivery outcome.

We use the open-source AWS Powertools for Lambda Python validation utility locally to check the synthetic report, impact and evidence schema before archiving and again after retrieval. SQLite holds the working demo. We implemented a Boto3 adapter for private Amazon S3 and tested it with a local stub. We have not verified it on AWS.

**AI assistance.** OpenAI Codex assisted with implementation, debugging, testing and documentation. The team should add any other tools it used before submitting.

**Credits.** React, React Flow, Vite, FastAPI and Pydantic use MIT licenses. TypeScript, Playwright, Boto3, Botocore and AWS Powertools use Apache 2.0. NetworkX and Uvicorn use BSD licenses. SQLite is public domain. See [frontend dependencies](../frontend/package-lock.json) and [backend dependencies](../backend/requirements.txt). HopeWinter is fictional.

## Recording script · 2 minutes 40 seconds

Use a new local database. Record the browser and a terminal showing only the validation test. Hide personal paths, browser profiles and environment values.

| Time      | Show                                                                                               | Say                                                                                                                                                                                                                                                   |
| --------- | -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0:00–0:20 | Load HopeWinter and point to the first distribution date                                           | “Imagine you coordinate a winter blanket delivery. A supplier payment needs checking before the order cutoff. WinterShield helps you decide what to look at first.”                                                                                   |
| 0:20–0:45 | Point to HW-T04, then the three alternatives                                                       | “The financial agent flagged this pending payout. The USD 1,200 under review is equivalent to 60 blankets, or 40 units of warm clothing, or 80 food kits. These are alternative comparisons. No supplies are known to be missing.”                    |
| 0:45–1:05 | Edit the blanket price to 25, save and reload                                                      | “The prices come from the coordinator. At 25 dollars the equivalent drops to 48. Our planned purchases now exceed budget. We need a revised quote before ordering.”                                                                                   |
| 1:05–1:35 | Show specialist findings, Lead Investigator, graph and FIN-HW-T04                                  | “Three specialists compare sign-ins, transactions and shared connections. The lead report ties findings to evidence. A link alone does not prove fraud. We should verify this recipient against the supplier invoice and check the delivery window.”  |
| 1:35–2:05 | Archive and retrieve from the Command Center. Show the validation test running                     | “AWS Powertools runs here on our machine. It checks a restricted report schema on write and read. This test also shows that unexpected fields are rejected. The storage you see is SQLite. Our optional S3 adapter has only been tested with a stub.” |
| 2:05–2:30 | Open Response Center, enter a fictional analyst name, record a decision, then show its audit entry | “An analyst records a reason and chooses whether to approve this simulation. The audit records the decision. Nothing moves money or changes a real account.”                                                                                          |
| 2:30–2:40 | Return to the distribution plan                                                                    | “Now the coordinator knows what to verify, how much purchasing power is under review, and which delivery date to protect.”                                                                                                                            |

## Submission checklist for the team

The [brief and judging criteria](https://www.wemakedevs.org/aws/winter) cover impact, AWS use, usability, execution and the recorded demo. The [official rules](https://www.wemakedevs.org/aws/winter/rules) require a new project built during the event. Confirm the actual start time, deadline, eligibility, student verification and all external credits. Git timestamps alone do not establish eligibility. Include a public repository with the demonstrated code, the writeup and a public or unlisted YouTube video under three minutes. Check access while signed out. Show the AWS validation step on screen.

Future work includes an authorized private-bucket verification, authenticated roles and operational testing with relief teams. The prototype was deployed to Amazon EC2 for demonstration. Live service availability and private S3 integration have not been independently verified. No real-world relief outcome or financial transaction is claimed.
