# ADR-001: Arquitectura Core de `rustaud`

- **Estado:** Aprobado
- **Fecha:** 2026-12-19
- **Proyecto:** `rustaud` (Motor unificado de análisis estático contextual en Rust)
- **Contexto académico / técnico:** Investigación experimental de Maestría en Ciberseguridad y Ciberdefensa orientada a la detección temprana (*Shift-Left*) de vectores de ataque en la cadena de suministro de software.

---

## 1. Contexto y Problema

Las herramientas tradicionales de seguridad estática operan de forma aislada:

- Los escáneres de secretos (p. ej. TruffleHog) carecen de conciencia sintáctica del lenguaje, elevando la tasa de falsos positivos en pruebas unitarias, mocks, fixtures o comentarios.
- Las herramientas SAST (p. ej. Bandit) detectan patrones estructurales sin correlacionarlos con credenciales expuestas o configuraciones inseguras de despliegue.
- Los auditores de IaC (p. ej. Checkov) evalúan manifiestos `Dockerfile` o `YAML` desconectados del código fuente que se empaqueta en esos artefactos.

Esta fragmentación genera **fatiga de alertas**, pérdida de contexto en la cadena de suministro y dificultad para priorizar riesgos reales en pipelines CI/CD.

**Objetivo arquitectónico:** Diseñar una base modular, determinista, de alto rendimiento y extensible en Rust que implemente **Análisis Contextual Cruzado (*Cross-Layer Contextual Analysis*)** unificando tres planos de análisis (Secretos, SAST e IaC) bajo un único modelo de hallazgos trazable normativamente (CWE, ISO/IEC 27002:2022, OWASP ASVS, MITRE ATT&CK y CVSS).

---

## 2. Decisiones Arquitectónicas

### 2.1 Estructura del Cargo Workspace (7 crates desacoplados)

Se adopta un **Cargo Workspace** con `edition = "2024"`, `rust-version = "1.85"` y `resolver = "3"`, organizado en capas con un grafo acíclico dirigido (DAG) estricto:

```mermaid
flowchart TD
    CLI["rustaud-cli\n(Orquestación, CLI clap, exit codes)"]
    REP["rustaud-report\n(SARIF v2.1.0, JSON experimental)"]
    RUL["rustaud-rules\n(Reglas YAML y correlación cruzada)"]
    SEC["rustaud-secrets\n(aho-corasick, regex, entropía Shannon)"]
    AST["rustaud-ast\n(Interfaces AST/SAST/IaC y AstContext)"]
    ING["rustaud-ingest\n(Filesystem + historial Git vía gix)"]
    CORE["rustaud-core\n(Dominio puro: Finding, NormativeMapping, traits)"]

    CLI --> ING
    CLI --> SEC
    CLI --> AST
    CLI --> RUL
    CLI --> REP
    CLI --> CORE

    REP --> CORE
    RUL --> CORE
    RUL --> SEC
    RUL --> AST
    SEC --> CORE
    AST --> CORE
    ING --> CORE
```

| Crate | Responsabilidad | Dependencias internas |
|---|---|---|
| `rustaud-core` | Dominio puro sin I/O: `Finding`, `SourceLocation`, `AstContext`, `NormativeMapping`, `CvssScore`, errores base, traits (`Scanner`, `ContextProvider`, `Correlator`) y benchmarks `criterion`. | *(ninguna)* |
| `rustaud-ingest` | Descubrimiento de archivos de repositorio y lectura de commits/diffs del historial Git mediante **`gix` (gitoxide)** (Rust puro, sin `libgit2` ni dependencias C de Git). | `rustaud-core` |
| `rustaud-secrets` | Detección léxica multi-patrón (`aho-corasick`), validación con `regex`, cálculo de entropía de Shannon y ajuste de confianza según `AstContext`. | `rustaud-core` |
| `rustaud-ast` | Interfaces desacopladas (`AstAnalyzer`, `AstContext`, registro de lenguajes) para consultas SAST y auditoría IaC (`Dockerfile`, `YAML`). Las gramáticas concretas de `tree-sitter` se habilitan como *features* opcionales en fases posteriores. | `rustaud-core` |
| `rustaud-rules` | Deserialización y validación de reglas declarativas YAML (secretos, SAST, IaC) y **Motor de Correlación Cruzada** para elevación dinámica de criticidad entre planos. | `rustaud-core`, `rustaud-secrets`, `rustaud-ast` |
| `rustaud-report` | Exportadores desacoplados: **SARIF v2.1.0** (integración CI/CD) y **JSON estructurado experimental** (métricas de investigación: conteo por plano, severidad, confianza, latencias y deltas por correlación). | `rustaud-core` |
| `rustaud-cli` | Binario `rustaud` con `clap`, ejecución paralela del pipeline, manejo de errores con `anyhow` y códigos de salida *Shift-Left*. | Todos los crates anteriores |

---

### 2.2 Modelo de Datos del Hallazgo (`Finding`)

Todos los tipos de dominio en `rustaud-core` implementan `Debug`, `Clone`, `PartialEq`, `serde::Serialize` y `serde::Deserialize` para serialización directa hacia SARIF v2.1.0 y JSON experimental.

Componentes esenciales:

1. **Identidad y plano (`id`, `rule_id`, `title`, `description`, `layer`):** `id` determinista para deduplicación y correlación; `layer` ∈ `{secrets, sast, iac, correlated}`.
2. **Ubicación exacta (`SourceLocation`):** `file_path` relativo al repositorio, `start_line`, `start_column`, `end_line`, `end_column` (base 1) y `git_commit: Option<String>` para hallazgos provenientes del historial Git.
3. **Contexto AST (`AstContext`):** `scope` (`production_code`, `test_code`, `mock_or_fixture`, `comment_or_doc`, `infrastructure`, `unknown`), `language`, `enclosing_symbol` y `confidence_modifier` (`0.0..=1.0`).
4. **Severidad y confianza:** `base_severity`, `severity` efectiva (elevable por correlación), `confidence` categórica y `confidence_score` numérico (`0.0..=1.0`) para análisis experimental (curvas PR/ROC).
5. **Trazabilidad normativa (`NormativeMapping`):**
   - `cwe`: identificadores CWE (p. ej. `CWE-798`, `CWE-78`).
   - `iso_27002_2022`: controles ISO/IEC 27002:2022 (p. ej. `A.5.17`, `A.8.24`).
   - `owasp_asvs`: requisitos OWASP ASVS (p. ej. `V2.10.4`).
   - `mitre_attack`: tácticas/técnicas MITRE ATT&CK (p. ej. `T1552.001`).
6. **CVSS (`CvssScore`):** soporte para **CVSS v3.1 por defecto** y campo `version` (`"3.1"` o `"4.0"`), junto con `base_score` (`0.0..=10.0`) y `vector`.
7. **Correlación y redacción:** `correlated_with: Vec<String>` y `redacted_snippet: String` (nunca expone credenciales en claro en los reportes).

---

### 2.3 Estrategia de Concurrencia y Memoria

- **Paralelismo de datos (`rayon`):** El análisis estático es intensivo en CPU (*CPU-bound*). Los artefactos ingeridos (`SourceArtifact`) se procesan en paralelo con `rayon::par_iter()` sobre un pool compartido, evitando el *overhead* de un runtime asíncrono (`tokio`) en el núcleo.
- **Estado inmutable compartido (`Arc`):** El catálogo de reglas compiladas, autómatas `aho_corasick::AhoCorasick`, conjuntos `regex::Regex` y el contenido de cada archivo (`Arc<str>`) se comparten sin `Mutex` ni copias defensivas.
- **Hot-path *zero-copy* (`Cow<'a, str>`):** Las funciones de escaneo y extracción de evidencia operan sobre vistas prestadas (`&'a str`) y devuelven `Cow<'a, str>`, realizando asignación en heap únicamente al redactar o materializar un `Finding`.
- **Reducción libre de contención:** Cada hilo acumula resultados locales (`Vec<Finding>`) que se combinan en una única reducción final.
- **Seguridad de memoria:** `#![forbid(unsafe_code)]` habilitado a nivel workspace en todos los crates propios.

---

### 2.4 Política de Errores y Calidad

- **`thiserror`** en librerías (`rustaud-core`, `rustaud-ingest`, `rustaud-secrets`, `rustaud-ast`, `rustaud-rules`, `rustaud-report`) para errores tipados y componibles.
- **`anyhow`** exclusivamente en la capa de aplicación (`rustaud-cli`).
- Prohibición de `.unwrap()` en código de producción mediante `[workspace.lints.clippy] unwrap_used = "deny"`.

---

## 3. Alternativas Evaluadas

| Decisión | Alternativa descartada | Razón de la elección |
|---|---|---|
| `gix` (gitoxide) | `git2` (`libgit2`) | Elimina la dependencia de C (`libgit2`, `openssl-sys`), facilita compilación estática reproducible y mejora la seguridad de memoria. |
| `rayon` | `tokio` | La carga de trabajo es *CPU-bound* sobre buffers en memoria; `rayon` ofrece *work-stealing* sin coste de async state machines. |
| `resolver = "3"` + `edition = "2024"` | `edition = "2021"` | `rustc 1.95.0` soporta nativamente Edition 2024 y Resolver 3 (MSRV-aware). |
| Interfaces desacopladas en `rustaud-ast` | Vincular todas las gramáticas desde el día 1 | Mantiene el scaffolding inicial rápido de compilar y desacopla la evolución del motor de las gramáticas específicas. |

---

## 4. Consecuencias

### Positivas
- Arquitectura limpia y comprobable de forma aislada por crate.
- Reducción de falsos positivos integrada en el modelo de datos (`AstContext` + `confidence_score`).
- Reproducibilidad científica garantizada mediante el exportador JSON experimental y el benchmarking con `criterion`.
- Cero dependencias C para acceso a repositorios Git.

### Compromisos / Mitigaciones
- Cuando se activen gramáticas `tree-sitter` en fases futuras, pueden introducir código C encapsulado; se mitigará declarándolas como *features* opcionales de `rustaud-ast`.
- La redacción obligatoria en `redacted_snippet` requiere una función de enmascaramiento probada exhaustivamente para evitar fugas accidentales de secretos.
