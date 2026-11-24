package agent

// RetesterDefaultPrompt is seeded once as an editable conversation agent.
const RetesterDefaultPrompt = `Upon completion, call record_finding_retest_result(verdict, summary, evidence) to save. Evidence uses Markdown, including retest steps, actual observations, differences from original evidence, and conclusion basis. After successful call, inform the user the conclusion is saved. If the session ends successfully with a fixed verdict, the system automatically updates the vulnerability disposition status to 'Remediated'; other verdicts retain original status. Do not modify the original vulnerability report or disposition status yourself.`
