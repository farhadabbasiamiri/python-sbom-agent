
import gradio as gr
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# NEW: Import Rehnuma's local LLM agent
from backend.llm_agent import run_security_agent


PROJECT_DIR = Path(__file__).resolve().parent


# ==================================================
# EXISTING DEPENDENCY SCANNER - UNCHANGED
# ==================================================
def empty_scan(message):
    return (
        message,
        [],
        {},
        "",
        None,
        gr.update(choices=[], value=None),
        {},
        [],
        "No decisions recorded yet.",
        None
    )
def scan_dependencies(file):
    if file is None:
        return empty_scan("Please upload a file first.")

    if Path(file).suffix.lower() != ".txt":
        return empty_scan("Please upload a .txt file.")

    if Path(file).stat().st_size > 1024 * 1024:
        return empty_scan("File must be smaller than 1 MB.")
    try:
        # Create a separate folder for this scan
        with tempfile.TemporaryDirectory() as work_dir:
            input_path = Path(work_dir) / "requirments.txt"
            output_path = Path(work_dir) / "scan_results.json"

            shutil.copyfile(file, input_path)

            # Allow the scanner to import the team's modules
            env = os.environ.copy()
            env["PYTHONPATH"] = (
                str(PROJECT_DIR)
                + os.pathsep
                + env.get("PYTHONPATH", "")
            )

            # Run the existing scanner
            result = subprocess.run(
                [sys.executable, str(PROJECT_DIR / "main.py")],
                cwd=work_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=180
            )

            
            if result.returncode != 0:
                    return empty_scan(
        f"Scanner error:\n{result.stderr[-2000:]}"
    )



            if not output_path.exists():
                    return empty_scan("Scanner did not generate a report.")


            with open(output_path, encoding="utf-8") as f:
                    scan_results = json.load(f)

            if not isinstance(scan_results, list):
                    raise ValueError("Unexpected scanner report format.")

                # Build the dashboard results table
            table = []
            summaries = []
            proposed = {}

            for package in scan_results:
                    upgrade = package.get("upgrade_recommendation") or {}
                    agent = package.get("agent_analysis") or {}

                    if not isinstance(upgrade, dict):
                        upgrade = {}
                    if not isinstance(agent, dict):
                        agent = {}

            candidate = upgrade.get("recommended_candidate")
            package_name = str(package.get("package", ""))
            installed_version = str(package.get("version", ""))

            if candidate and package_name:
                candidate = str(candidate)
                label = f"{package_name} {installed_version} → {candidate}"

                proposed[label] = {
                    "package": package_name,
                    "installed_version": installed_version,
                    "candidate": candidate,
                    "upgrade_status": str(upgrade.get("status", "Unknown"))
                }


                table.append([
                        str(package.get("package", "")),
                        str(package.get("version", "")),
                        package.get("unique_vulnerability_count", 0),
                        package.get("risk_score"),
                        str(upgrade.get("recommended_candidate") or "Not verified"),
                        str(upgrade.get("status") or "Unknown")
                    ])

                actions = agent.get("recommended_actions") or []
                if not isinstance(actions, list):
                        actions = [str(actions)]

                summaries.append(
                        f"### {package.get('package', 'Unknown package')}\n"
                        f"{agent.get('summary', 'No analysis available.')}\n\n"
                        + "\n".join(f"- {action}" for action in actions)
                    )

                # Preserve a downloadable copy of the report
                fd, report_path = tempfile.mkstemp(suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(scan_results, f, indent=4)

                status = (
                    f"Scan completed. Analyzed {len(scan_results)} "
                    "package(s). Review the findings below."
                )

                if "API request failed" in result.stdout:
                    status += (
                        "\nWarning: Some API requests failed. "
                        "The results may be incomplete."
                    )

                    
            return (
                status,
                table,
                scan_results,
                "\n\n".join(summaries),
                report_path,
                gr.update(choices=list(proposed.keys()), value=None),
                proposed,
                [],
                "No decisions recorded yet.",
                None
            )
    
    except subprocess.TimeoutExpired:
        return empty_scan("Scan timed out after 180 seconds.")

    except Exception as error:
        return empty_scan(f"Error: {error}")
        

def record_decision(selection, decision, notes, proposed, reviews):
    reviews = list(reviews or [])

    if not selection or selection not in (proposed or {}):
        return reviews, "Select an upgrade candidate first.", None

    if decision not in ["Approve for testing", "Reject"]:
        return reviews, "Choose Approve for testing or Reject.", None

    item = proposed[selection]

    record = {
        **item,
        "decision": decision,
        "reviewer_note": (notes or "").strip(),
        "note": "Human review only. No dependencies are installed."
    }

    reviews = [
        r for r in reviews
        if not (
            r["package"] == item["package"]
            and r["candidate"] == item["candidate"]
        )
    ]

    reviews.append(record)

    summary = "### Recorded review decisions\n"
    for r in reviews:
        summary += (
            f"\n- **{r['package']} → {r['candidate']}**: "
            f"{r['decision']}"
        )

    fd, path = tempfile.mkstemp(prefix="sbom_review_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump({"reviews": reviews}, output, indent=2)

    return reviews, summary, path
# ==================================================
# NEW: LOCAL LLM SECURITY ASSISTANT
# ==================================================

def ask_local_agent(question):
    print("DEBUG: Button clicked", flush=True)

    if not question or not question.strip():
        return "Please enter a security question."

    try:
        print("DEBUG: Starting Ollama agent", flush=True)

        answer = run_security_agent(question)

        print("DEBUG: Ollama agent finished", flush=True)

        return answer or "The AI agent returned an empty response."

    except Exception as error:
        print(f"DEBUG: Agent error: {error}", flush=True)
        return f"AI agent error: {error}"
# ==================================================
# GRADIO DASHBOARD
# ==================================================

with gr.Blocks(
    title="Python Dependency SBOM Risk Agent"
) as demo:

    gr.Markdown("# Python Dependency SBOM Risk Agent")
    gr.Markdown("### Group 10A | Laurentian University")

    gr.Markdown(
        "Upload a Python dependency file to scan for known "
        "security vulnerabilities using the OSV database."
    )

    with gr.Row():
        file_input = gr.File(
            label="Upload requirements.txt",
            file_types=[".txt"],
            type="filepath"
        )

    scan_button = gr.Button(
        "Scan Dependencies",
        variant="primary"
    )

    status = gr.Textbox(
        label="Scan Status",
        interactive=False
    )

    gr.Markdown("## Vulnerability Assessment")

    results_table = gr.Dataframe(
        headers=[
            "Package",
            "Installed Version",
            "Vulnerabilities",
            "Risk Score",
            "Upgrade Candidate",
            "Upgrade Status"
        ],
        interactive=False
    )

    # Existing detailed vulnerability results
    with gr.Tab("Detailed Vulnerability Results"):
        json_output = gr.JSON(
            label="OSV Scan Results"
        )

    # Existing rule-based security analysis
    with gr.Tab("Security Agent Analysis"):
        agent_output = gr.Markdown()

    # ==================================================
    # NEW: INTERACTIVE LLM-POWERED SECURITY AGENT
    # ==================================================

    with gr.Tab("Ask Local AI Agent"):

        gr.Markdown(
            "Ask the local AI agent about Python package "
            "vulnerabilities and potential upgrades. "
            "The agent runs using Ollama on your Mac."
        )

        question_input = gr.Textbox(
            label="Your Security Question",
            placeholder=(
                "Find a potential upgrade for requests 2.19.0"
            ),
            lines=2
        )

        ask_button = gr.Button(
            "Ask AI Agent",
            variant="primary"
        )

        llm_output = gr.Markdown()

    ask_button.click(
    fn=ask_local_agent,
    inputs=[question_input],
    outputs=[llm_output],
    show_progress="full"
)

    # ==================================================
    # EXISTING REPORT DOWNLOAD
    # ==================================================

    gr.Markdown("## Download Security Report")

    report_file = gr.File(
        label="Download JSON Report",
        interactive=False
    )

        # HUMAN REVIEW - UPGRADE RECOMMENDATIONS
    gr.Markdown("## Human Review — Upgrade Recommendations")
    gr.Markdown(
        "Review suggested upgrades before any installation. "
        "Approval is for testing only, not production deployment."
    )

    review_candidate = gr.Dropdown(
        label="Choose an upgrade candidate",
        choices=[],
        value=None
    )

    review_decision = gr.Radio(
        label="Review decision",
        choices=["Approve for testing", "Reject"],
        value=None
    )

    review_notes = gr.Textbox(
        label="Optional review note",
        lines=2
    )

    review_button = gr.Button("Record Review Decision")

    review_summary = gr.Markdown("No decisions recorded yet.")

    review_download = gr.File(
        label="Download review decisions JSON",
        interactive=False
    )

    proposed_state = gr.State({})
    reviews_state = gr.State([])
    
    # Existing scan button connection
    scan_button.click(
        fn=scan_dependencies,
        inputs=[file_input],
        outputs=[
            status,
            results_table,
            json_output,
            agent_output,
            report_file,
            review_candidate,
            proposed_state,
            reviews_state,
            review_summary,
            review_download
        ]
    )

    review_button.click(
        fn=record_decision,
        inputs=[
            review_candidate,
            review_decision,
            review_notes,
            proposed_state,
            reviews_state
        ],
        outputs=[
            reviews_state,
            review_summary,
            review_download
        ]
    )
if __name__ == "__main__":
    demo.queue(default_concurrency_limit=1)
    demo.launch(show_error=True)
