use utoipa::OpenApi;

use super::{erasures, log_findings, masking, scans};

#[derive(OpenApi)]
#[openapi(
    paths(scans::run_scan, erasures::start_erasure, erasures::read_erasure, masking::masking_patterns, log_findings::list_log_findings),
    components(schemas(crate::store::Finding, crate::store::StepState, crate::store::Anonymization, erasures::ErasureResponse, erasures::ErasureRefused, crate::store::Step, crate::store::StepStatus, crate::masking::MaskingPattern, crate::store::LogFinding, log_findings::LogFindingsPage)),
    tags((name = "Compliance", description = "Per-instance compliance service (MAIR-498): scan, erasure, journal"))
)]
pub struct V1Doc;
