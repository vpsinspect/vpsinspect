package checks

import (
	"os"

	"github.com/vpsinspect/vpsinspect/pkg/baseline"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func runDriftBaseline(f facts.Facts) Result {
	saved, err := baseline.Load(baseline.DefaultPath)
	if err != nil {
		if os.IsNotExist(err) {
			return result(StatusNotApplicable,
				"No drift baseline saved yet.",
				"After your server looks right, run: sudo vpsinspect baseline save",
				"baseline file not found at "+baseline.DefaultPath)
		}
		return result(StatusUnknown,
			"Drift baseline exists but could not be read.",
			"Fix permissions on "+baseline.DefaultPath+" or re-save the baseline.",
			err.Error())
	}
	current := baseline.FromFacts(f)
	changes := baseline.Diff(saved, current)
	if len(changes) == 0 {
		return result(StatusPass,
			"Public listeners and Docker publishes match the saved baseline.",
			"Re-save after intentional changes: sudo vpsinspect baseline save",
			"baseline saved "+saved.SavedAt.Format("2006-01-02"))
	}
	ev := append([]string{}, changes...)
	return result(StatusFail,
		"Public attack surface drifted since the last baseline save.",
		"Review each change below; if intentional, run baseline save again. If not, investigate compromise.",
		ev...)
}