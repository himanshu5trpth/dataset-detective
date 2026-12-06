# Drift Metrics & Numeric Comparison Reference

Dataset Detective computes all drift metrics using the Python 3.10+ standard library so runs are deterministic across laptops and CI runners.

## 1. Numeric Cell Equivalence (`--atol`, `--rtol`)

Two numeric cells $a$ and $b$ match within tolerance when:

$$|a - b| \le \text{atol} + \text{rtol} \cdot \max(|a|, |b|)$$

Defaults: `--atol 1e-9`, `--rtol 1e-6`. Missing/sentinel values (`""`, `NA`, `N/A`, `null`, `None`, `NaN`, `-999`, `-9999`) never match finite numbers, and differing sentinel spellings (such as `""` changed to `"-999"`) are flagged as cell mutations.

## 2. Population Stability Index (PSI)

For numeric columns:
1. Build up to 10 quantile bin edges from the `before` distribution (ignoring missing/sentinel values).
2. Count proportions $p_i$ (`before`) and $q_i$ (`after`) per bin, floored at $\epsilon = 10^{-4}$ when zero to prevent $\log(0)$.
3. Sum across bins:

$$\text{PSI} = \sum_{i=1}^{K} (q_i - p_i) \ln\left(\frac{q_i}{p_i}\right)$$

Typical thresholds:
- `PSI < 0.10`: negligible shift (`PASS`)
- `0.10 <= PSI < 0.25`: moderate shift (`WARNING`)
- `PSI >= 0.25`: substantial shift (`FAIL` when gated, or column `FAIL`)

When two datasets contain the exact same multiset of values (such as `identical_reordered`), $p_i = q_i$ for every bin and `PSI = 0.0`.

## 3. Exact Two-Sample Kolmogorov-Smirnov Statistic (`KS D`)

For sorted numeric arrays of sizes $n_1$ and $n_2$:

$$D = \sup_x |F_{\text{before}}(x) - F_{\text{after}}(x)|$$

`datadiff` walks the merged empirical CDFs step-by-step in pure Python (no SciPy dependency) and computes the asymptotic Smirnov $p$-value for context.

## 4. Jensen-Shannon Divergence (JSD, base 2)

For categorical columns with probability vectors $P$ and $Q$ over the union of categories, and mixture $M = \frac{1}{2}(P + Q)$:

$$\text{JSD}(P \parallel Q) = \frac{1}{2}\sum_c p_c \log_2\left(\frac{p_c}{m_c}\right) + \frac{1}{2}\sum_c q_c \log_2\left(\frac{q_c}{m_c}\right)$$

Bounded in $[0, 1]$, symmetric, and equal to `0.0` when category frequencies match.

## 5. Unit-Scale Multiplier Hints

When `KS D >= 0.35`, `datadiff` tests common unit conversion factors (`10x`, `100x`, `1000x`, `18.0182x` for `mg/dL <-> mmol/L`, `2.54x` for `in <-> cm`, `2.20462x` for `kg <-> lb`, and their reciprocals). A hint fires only when multiplying the `before` values by a candidate factor collapses `KS D` below `0.15` and cuts it by more than `65%`.

## 6. Epistemic Rule: Descriptive Framing Only

Drift numbers and label-flip counts describe **what changed in the data table**. They justify testable hypotheses (for example checking ETL unit conversions or annotation commits) and never assert that drift caused a specific model metric shift without controlled re-evaluation.
