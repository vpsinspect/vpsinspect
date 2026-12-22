package report

import (
	"fmt"
	"io"
	"strings"
)

func writePlanAutomation(w io.Writer, actions []PlanAction, st style) {
	if len(actions) == 0 {
		outPrintln(w)
		outPrintf(w, "  %s\n", st.dim("  ⚙ No automated fixes queued — scored checks pass or need manual steps above."))
		return
	}
	outPrintln(w)
	outPrintf(w, "  %s\n", st.bold("  ⚙  securemyvps can automate (preview first)"))
	outPrintf(w, "  %s\n", st.dim("  Run apply --dry-run before --yes. Keep a second SSH session open for disruptive items."))
	outPrintln(w)
	for i, a := range actions {
		auto := "manual"
		if a.Automated {
			auto = "ready"
		}
		outPrintf(w, "  %s  %s\n", st.bold(fmt.Sprintf("%d.", i+1)), st.bold(a.Title))
		outPrintf(w, "     %s %s · %s\n", riskEmojiPlan(a.Risk), st.dim(a.RuleID), st.dim(auto))
		if a.SkipReason != "" {
			outPrintf(w, "     %s %s\n", st.yellow("skip"), st.dim(a.SkipReason))
		}
		outPrintln(w)
	}
	outPrintf(w, "  %s %s\n", st.dim("→"), "sudo securemyvps apply --dry-run --yes")
}

func riskEmojiPlan(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "safe":
		return "🟢 safe"
	case "moderate":
		return "🟡 moderate"
	case "disruptive":
		return "🔴 disruptive"
	default:
		return "• " + risk
	}
}