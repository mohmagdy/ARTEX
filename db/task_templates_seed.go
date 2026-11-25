package db

import "errors"

// builtinTaskTemplates are the shipped task presets inserted on every startup
// (seedTaskTemplates, wired into seedBuiltins). Insert-if-missing keyed by the
// name's nkey: an existing row — user-edited or not — is never overwritten, and
// a deleted preset is restored on the next start. Same seed policy as the
// browser MCP / skill-visibility seeds.
type builtinTaskTemplate struct {
	Category    string
	Name        string
	Description string
	Goal        string
}

var builtinTaskTemplates = []builtinTaskTemplate{
	{
		Category:    "Penetration Testing",
		Name:        "Single-Domain Full Penetration Test",
		Description: "Target: ",
		Goal: "Conduct bug-bounty-style vulnerability discovery against the target given in the task description, " +
			"following this cadence: first confirm scope and enumerate every live web entry point (including " +
			"non-80/443 ports and endpoints referenced in JS files and pages); for each entry point, map its " +
			"functional surface (parameters, identity/auth model, business actions) before probing vulnerability " +
			"class by vulnerability class; for any suspicious finding, run multiple rounds of verification with " +
			"varied payloads, parameter variants, and different identity perspectives; after logging each confirmed " +
			"finding, return to any entry points not yet exhausted and continue. Completion means every discoverable " +
			"endpoint of every live asset in scope has been tested and the main attack surface is exhausted — not a " +
			"count of findings or endpoints tested.",
	},
	{
		Category:    "Penetration Testing",
		Name:        "Bulk Asset Full Penetration Test",
		Description: "List: ",
		Goal: "Conduct bug-bounty-style vulnerability discovery against the asset list given in the task description. " +
			"The list may be pasted text or a file path — if it's a path, read the file first to get the full list, " +
			"and register every target in it into the test scope. Start with liveness confirmation and value " +
			"tiering, prioritizing high-value targets (assets with login, payment, API, admin panel, or sensitive " +
			"business functionality). Discovery cadence: enumerate every web entry point of each live asset " +
			"(including non-80/443 ports and endpoints referenced in JS); for each entry point, map its functional " +
			"surface before probing vulnerability class by vulnerability class; for any suspicious finding, run " +
			"multiple rounds of verification with varied payloads, parameter variants, and different identity " +
			"perspectives; after logging each confirmed finding, return to any entry points not yet exhausted and " +
			"continue. Completion means every discoverable endpoint of every live asset in the list has been tested " +
			"and the main attack surface is exhausted — not a count of findings or assets tested.",
	},
	{
		Category:    "Asset Mapping",
		Name:        "Asset Mapping",
		Description: "List: ",
		Goal: "Complete asset inventory and attack-surface mapping for the asset list given in the task description. " +
			"The list may be pasted text or a file path — if it's a path, read the file first to get the full list. " +
			"Confirm liveness item by item; fingerprint each live asset and classify its tech stack; register every " +
			"discovered web entry point, port service, admin panel, API endpoint, and login entry into the asset " +
			"graph as input for later penetration tasks. Completion means every item in the list has been processed " +
			"— spot-checking to an early stop is not allowed. This task is mapping only; do not exploit " +
			"vulnerabilities.",
	},
}

// seedTaskTemplates inserts the shipped task presets and their categories,
// skipping anything whose name already exists (user-owned from then on).
func (d *DB) seedTaskTemplates() error {
	categoryIDs := make(map[string]int64)
	for _, tmpl := range builtinTaskTemplates {
		if _, ok := categoryIDs[tmpl.Category]; ok {
			continue
		}
		category, err := d.CreateTaskCategory(tmpl.Category)
		switch {
		case err == nil:
			categoryIDs[tmpl.Category] = category.ID
		case errors.Is(err, ErrTaskCategoryNameConflict):
			categories, listErr := d.ListTaskCategories()
			if listErr != nil {
				return listErr
			}
			for _, existing := range categories {
				if existing.Name == tmpl.Category {
					categoryIDs[tmpl.Category] = existing.ID
					break
				}
			}
			if _, ok := categoryIDs[tmpl.Category]; !ok {
				return errors.Join(err, ErrTaskCategoryNotFound)
			}
		default:
			return err
		}
	}
	for _, tmpl := range builtinTaskTemplates {
		categoryID := categoryIDs[tmpl.Category]
		if _, err := d.CreateTaskTemplate(TaskTemplateInput{
			Name:        tmpl.Name,
			Description: tmpl.Description,
			Goal:        tmpl.Goal,
			CategoryID:  &categoryID,
		}); err != nil && !errors.Is(err, ErrTaskTemplateNameConflict) {
			return err
		}
	}
	return nil
}
