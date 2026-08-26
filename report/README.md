# Report

`SandboxEscapeFinder_Report.tex` is a professional write-up of this project
(problem, threat model, architecture with a workflow diagram, results, and the
false-positive/negative analysis).

## Produce the PDF

### Option A — Overleaf (no install, easiest)
1. Go to <https://www.overleaf.com> and create a free account.
2. **New Project → Upload Project** (or Blank Project) and upload
   `SandboxEscapeFinder_Report.tex`.
3. Set the compiler to **pdfLaTeX** (Menu → Compiler) and click **Recompile**.
4. Download the PDF.

### Option B — Local LaTeX
Install a TeX distribution, then run pdfLaTeX twice (so the table of contents and
cross-references resolve):

```bash
# Windows: install MiKTeX (https://miktex.org/download)
# macOS:   install MacTeX;  Linux: sudo apt install texlive-full
pdflatex SandboxEscapeFinder_Report.tex
pdflatex SandboxEscapeFinder_Report.tex
```

### Option C — Tectonic (single self-contained binary)
```bash
# https://tectonic-typesetting.github.io/
tectonic SandboxEscapeFinder_Report.tex
```

## Notes
- The document uses only standard packages (`geometry`, `booktabs`, `listings`,
  `tikz` with `shapes.geometric`, `hyperref`, `fancyhdr`) available in any full
  TeX distribution and on Overleaf.
- Run pdfLaTeX **twice** locally so the `\tableofcontents` and figure/table
  references are correct.
