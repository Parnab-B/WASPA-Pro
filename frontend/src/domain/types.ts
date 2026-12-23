export type EvidenceStatus =
  | "Verified"
  | "Observed"
  | "Historical"
  | "Inferred"
  | "Unavailable"
  | "Redacted"
  | "Conflicting";

export type EvidencedField = {
  value: unknown;
  status: EvidenceStatus;
  source: string;
  source_url?: string | null;
  retrieved_at?: string | null;
  confidence: "High" | "Medium" | "Low";
  notes?: string | null;
};

export type FormattedTimestamp = {
  raw_value?: string | null;
  utc_display: string;
  local_display: string;
  local_timezone: string;
  precision: "exact_timestamp" | "date_only" | "year_month" | "unknown";
  status: EvidenceStatus;
  source?: string | null;
};

export type ContactEntity = {
  role: string;
  name: EvidencedField;
  organization: EvidencedField;
  email: EvidencedField;
  phone: EvidencedField;
  street: EvidencedField;
  city: EvidencedField;
  state_province: EvidencedField;
  postal_code: EvidencedField;
  country: EvidencedField;
};

export type WhoisSnapshot = {
  snapshot_id?: string | null;
  retrieved_at_utc: string;
  source: string;
  source_url?: string | null;
  registrar?: string | null;
  nameservers: string[];
  status_codes: string[];
  registrant_org?: string | null;
  creation_date_raw?: string | null;
  expiry_date_raw?: string | null;
  updated_date_raw?: string | null;
  raw_excerpt: string;
  evidence_status: EvidenceStatus;
};

export type HistoricalWhoisChange = {
  event_date: FormattedTimestamp;
  field_changed: string;
  previous_value?: string | null;
  new_value?: string | null;
  data_source: string;
  confidence: "High" | "Medium" | "Low";
  verification_status: EvidenceStatus;
  notes?: string | null;
};

export type DnsRecordEntry = {
  record_type: string;
  name: string;
  value: string;
  ttl?: number | null;
  priority?: number | null;
  provider_hint?: string | null;
  first_seen_utc?: string | null;
  last_seen_utc?: string | null;
  status: EvidenceStatus;
  source: string;
};

export type DnsChangeEvent = {
  detected_at_utc: string;
  change_type: string;
  record_type: string;
  previous_values: string[];
  new_values: string[];
  source: string;
  status: EvidenceStatus;
};

export type IpHostingRecord = {
  ip_address: string;
  ip_version: 4 | 6;
  is_current: boolean;
  asn?: string | null;
  isp_operator?: string | null;
  organization?: string | null;
  hosting_provider?: string | null;
  cloud_provider?: string | null;
  country?: string | null;
  region?: string | null;
  reverse_dns?: string | null;
  first_seen_utc?: string | null;
  last_seen_utc?: string | null;
  source: string;
  source_url?: string | null;
  status: EvidenceStatus;
};

export type CertificateRecord = {
  subject: string;
  issuer: string;
  sans: string[];
  serial_number?: string | null;
  valid_from: FormattedTimestamp;
  valid_until: FormattedTimestamp;
  sha256_fingerprint?: string | null;
  public_key_algorithm?: string | null;
  public_key_bits?: number | null;
  signature_algorithm?: string | null;
  cert_status: string;
  source: string;
  source_url?: string | null;
  evidence_status: EvidenceStatus;
};

export type SubdomainRecord = {
  subdomain: string;
  discovery_source: string;
  first_seen_utc?: string | null;
  last_seen_utc?: string | null;
  resolved_ips: string[];
  http_status?: number | null;
  https_status?: number | null;
  tls_issuer?: string | null;
  tls_valid_until?: string | null;
  evidence_status: EvidenceStatus;
};

export type ReputationIndicator = {
  source: string;
  source_url?: string | null;
  category: string;
  verdict: string;
  severity: "High" | "Medium" | "Low" | "Informational";
  details: string;
  observation_date_utc: string;
  evidence_status: EvidenceStatus;
};

export type TimelineEvent = {
  timestamp: FormattedTimestamp;
  sort_key: string;
  category: string;
  title: string;
  description: string;
  previous_value?: string | null;
  new_value?: string | null;
  source: string;
  source_url?: string | null;
  verification_status: EvidenceStatus;
  confidence: "High" | "Medium" | "Low";
};

export type DataSourceMetadata = {
  source_name: string;
  url?: string | null;
  retrieved_at_utc: string;
  status: string;
  http_status?: number | null;
  cached: boolean;
  notes?: string | null;
};

export type DomainIntelligenceReport = {
  scan_id: string;
  domain: string;
  fqdn: string;
  generated_at_utc: string;
  generated_at_local: string;
  cached: boolean;
  overview: {
    domain: string;
    fqdn: string;
    tld: string;
    registrar?: string | null;
    creation_date_utc: string;
    expiry_date_utc: string;
    domain_age_days?: number | null;
    remaining_days?: number | null;
    dnssec_status: string;
    primary_ips: string[];
    nameservers: string[];
    tls_status: string;
    subdomain_count: number;
    certificate_count: number;
    timeline_event_count: number;
    malicious_indicators_count: number;
    privacy_protected: boolean;
    historical_whois_available: boolean;
  };
  registration: {
    domain: string;
    fqdn: string;
    tld: string;
    creation_date: FormattedTimestamp;
    last_updated_date: FormattedTimestamp;
    expiry_date: FormattedTimestamp;
    remaining_days?: number | null;
    remaining_period_display: string;
    status_codes: string[];
    registrar_name: EvidencedField;
    registrar_iana_id: EvidencedField;
    registrar_website: EvidencedField;
    registrar_abuse_contact: EvidencedField;
    registry_info: EvidencedField;
    registration_country: EvidencedField;
    dnssec_status: EvidencedField;
    whois_rdap_server?: string | null;
    data_source: string;
    last_checked_utc: string;
    last_checked_local: string;
    conflicts: string[];
  };
  registrant: {
    registrant: ContactEntity;
    administrative: ContactEntity;
    technical: ContactEntity;
    billing: ContactEntity;
    privacy_protected: boolean;
    privacy_notice: string;
    registrar_entity?: string | null;
    reseller_entity: EvidencedField;
    hosting_provider_distinction: string;
  };
  whois_snapshots: WhoisSnapshot[];
  history: {
    historical_provider_configured: boolean;
    earliest_recorded_date: FormattedTimestamp;
    first_observation_utc?: string | null;
    latest_observation_utc?: string | null;
    snapshot_count: number;
    events: HistoricalWhoisChange[];
    limitations: string[];
  };
  dns: {
    records: DnsRecordEntry[];
    dns_provider: EvidencedField;
    nameserver_provider: EvidencedField;
    mail_provider: EvidencedField;
    spf_summary: EvidencedField;
    dmarc_summary: EvidencedField;
    dkim_records: DnsRecordEntry[];
    dnssec_details: EvidencedField;
    changes: DnsChangeEvent[];
    ownership_disclaimer: string;
  };
  hosting: {
    current_ips: IpHostingRecord[];
    historical_ips: IpHostingRecord[];
    separation_notice: string;
  };
  certificates: {
    live_certificate?: CertificateRecord | null;
    first_observed_certificate?: CertificateRecord | null;
    historical_certificates: CertificateRecord[];
    renewal_count: number;
    limitations: string[];
  };
  subdomains: {
    total_discovered: number;
    subdomains: SubdomainRecord[];
    scope_notice: string;
  };
  reputation: {
    domain_age_days?: number | null;
    overall_assessment: string;
    malicious_indicators_count: number;
    phishing_reports: string[];
    malware_associations: string[];
    suspicious_dns_changes: string[];
    certificate_anomalies: string[];
    indicators: ReputationIndicator[];
    accuracy_notice: string;
  };
  timeline: TimelineEvent[];
  data_sources: DataSourceMetadata[];
  limitations: string[];
};
