export type ScanMode = "passive" | "safe" | "authorized";

export type ParameterFinding = {
  url: string;
  location: string;
  method: string;
  name: string;
  value?: string | null;
  values: string[];
  value_type: string;
  data_format: string;
  field_type?: string | null;
  form_action?: string | null;
  required?: boolean;
  label?: string | null;
  sensitive_hint?: boolean;
  inferred?: boolean;
  observations: string[];
};

export type EndpointFinding = {
  source_url: string;
  endpoint: string;
  method: string;
  content_type?: string | null;
  source: string;
  query_parameters: string[];
  form_fields: string[];
  last_observed_at?: string | null;
};

export type ParameterIntelligence = {
  name: string;
  location: string;
  method: string;
  endpoint: string;
  observed_value_type: string;
  data_format: string;
  category: string;
  likely_purpose: string;
  application_function: string;
  sensitivity: "High" | "Medium" | "Low";
  validation_indicators: string[];
  observed_behaviour: string[];
  related_vulnerabilities: string[];
  confidence: "High" | "Medium" | "Low";
  confidence_score: number;
  supporting_evidence: string[];
};

export type BehaviourDiff = {
  parameter: string;
  endpoint: string;
  location: string;
  original_value?: string | null;
  probe_value: string;
  status_baseline?: number | null;
  status_probe?: number | null;
  size_baseline: number;
  size_probe: number;
  meaningful_difference: boolean;
  notes: string[];
};

export type RiskScore = {
  cvss_v4_vector?: string | null;
  cvss_v4_score?: number | null;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  confidence: "High" | "Medium" | "Low";
  exploitability_evidence: string;
  business_impact: string;
  evidence_quality: string;
};

export type EvidencePackage = {
  scan_id: string;
  timestamp: string;
  endpoint: string;
  method: string;
  parameter_name?: string | null;
  parameter_location?: string | null;
  response_status?: number | null;
  relevant_headers: Record<string, string>;
  detection_logic: string;
  baseline_comparison?: string | null;
  observed_behaviour: string;
  confidence: string;
  validation_status: string;
};

export type VulnerabilityFinding = {
  finding_name: string;
  endpoint: string;
  parameter?: string | null;
  location?: string | null;
  category: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  confidence: "High" | "Medium" | "Low";
  validation_status: string;
  detection_method: string;
  evidence: string;
  evidence_package?: EvidencePackage | null;
  risk_score: RiskScore;
  limitations: string;
  remediation: string;
};

export type AIParameterAnalysis = {
  parameter: string;
  endpoint: string;
  location: string;
  likely_control: string;
  application_purpose: string;
  affected_functionality: string;
  relevant_categories: string[];
  observed_facts: string[];
  inferences: string[];
  security_hypothesis: string;
  unverified_suspicion?: string | null;
  confirmed_finding?: string | null;
  recommended_safe_validation: string;
  remediation: string;
  source: "llm" | "deterministic";
};

export type ScanResult = {
  target: string;
  final_url?: string | null;
  target_available: boolean;
  status_code?: number | null;
  tls_status: string;
  content_type?: string | null;
  title?: string | null;
  scan_mode: ScanMode;
  pages_visited: string[];
  requested_urls: string[];
  findings: ParameterFinding[];
  endpoints: EndpointFinding[];
  intelligence: ParameterIntelligence[];
  behaviour_diffs: BehaviourDiff[];
  vulnerability_findings: VulnerabilityFinding[];
  ai_analyses: AIParameterAnalysis[];
  observations: string[];
  errors: string[];
  cancelled: boolean;
  elapsed_seconds: number;
};

export type HistoryItem = {
  scan_id: string;
  created_at: string;
  target: string;
  scan_mode?: string;
  status_code?: number | null;
  findings_count?: number;
  vulnerabilities_count?: number;
};

export type ConfigInfo = {
  max_urls: number;
  max_pages: number;
  max_depth: number;
  max_concurrency: number;
  timeout_seconds: number;
  request_delay_seconds: number;
  verify_tls: boolean;
  require_allowlist: boolean;
  allow_private_targets: boolean;
  allowed_hosts: string[];
  ai_configured: boolean;
  api_key_required: boolean;
};

export type AuditItem = {
  id?: number;
  created_at: string;
  scan_id?: string | null;
  action: string;
  targets: string[];
  authorized: boolean;
  authorization_note: string;
  scan_mode: string;
  outcome: string;
};
