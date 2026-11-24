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
		Category:    "Penetration test",
		Name:        "Single domain full-scale penetration",
		Description: "Target:",
		Goal: "Conduct SRC vulnerability mining on the targets given in the task description, following this rhythm: first confirm scope and enumerate all live web entry points (including non-80/443 ports," +
			"JS files and referenced interfaces in pages); for each entry, map functional surfaces (parameters, identity systems, business actions) then probe vulnerability classes one by one; for suspicious points, swap payloads," +
			"Validate with multiple payloads, parameter variants, and different identity perspectives; after registering each valid vulnerability, return to unexhausted entry points. Completion standard: every live asset within scope." +
			"Each discoverable interface tested and major vulnerability surfaces probed, not just count of found vulns or tested interfaces.",
	},
	{
		Category:    "Penetration test",
		Name:        "Full-scale penetration for batch assets",
		Description: "List:",
		Goal: "Perform SRC vulnerability mining on the asset list provided in the task description. The list may be pasted text or a file path; if it is a path, read the file first to obtain the complete list." +
			"Register all targets from the list into the test scope. Start with liveness checks and value stratification, prioritizing high-value targets (assets with login, payment, API, admin, or sensitive business)." +
			"Enumeration rhythm: enumerate all Web entry points for each live asset (including non-80/443 ports and JS-referenced APIs); after mapping functional surfaces, probe each vulnerability class sequentially." +
			"Validate with multiple payloads, parameter variants, and different identity perspectives; after registering each valid vulnerability, return to unexhausted entry points." +
			"Completion criteria: every live asset's every discoverable interface must be tested and major vulnerability surfaces probed, not just count of found vulns or tested assets.",
	},
	{
		Category:    "asset inventory",
		Name:        "asset inventory",
		Description: "List:",
		Goal: "Complete asset inventory and attack surface mapping for the asset list provided in the task description. The list may be pasted text or a file path; if it is a path, read the file first to obtain the complete list." +
			"Verify liveness for each item; perform fingerprinting and tech stack classification on every live asset; discovered web entry points, port services, admin panels, API interfaces," +
			"All login entry points registered in the asset graph as input for follow-up penetration tasks. Completion criteria: every item in the list must be fully processed; no sampling-based convergence allowed." +
			"This task performs only reconnaissance, not exploitation.",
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
