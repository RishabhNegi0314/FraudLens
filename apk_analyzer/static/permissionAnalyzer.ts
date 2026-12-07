import type {
  AnalysisFinding,
  ClassifiedPermission,
  PermissionCapabilityDomain,
  PermissionCombinationAlert,
  PermissionIntelligenceResult,
  PermissionProtectionLevel,
} from '../analysisTypes';

interface PermissionMeta {
  level: PermissionProtectionLevel;
  domain: PermissionCapabilityDomain;
  rationale: string;
}

const KNOWN_PERMISSIONS: Record<string, PermissionMeta> = {
  // Normal network / device state permissions
  INTERNET: {
    level: 'normal',
    domain: 'network',
    rationale: 'Allows opening network sockets; standard across networked Android apps.',
  },
  ACCESS_NETWORK_STATE: {
    level: 'normal',
    domain: 'network',
    rationale: 'Allows checking network connectivity state.',
  },
  ACCESS_WIFI_STATE: {
    level: 'normal',
    domain: 'network',
    rationale: 'Allows reading Wi-Fi connection status.',
  },
  WAKE_LOCK: {
    level: 'normal',
    domain: 'system_control',
    rationale: 'Keeps CPU/screen awake during playback or background tasks.',
  },
  VIBRATE: {
    level: 'normal',
    domain: 'other',
    rationale: 'Allows triggering device vibration feedback.',
  },
  RECEIVE_BOOT_COMPLETED: {
    level: 'normal',
    domain: 'system_control',
    rationale: 'Allows scheduling jobs or services after device boot.',
  },
  FOREGROUND_SERVICE: {
    level: 'normal',
    domain: 'system_control',
    rationale: 'Allows running user-visible foreground services.',
  },

  // Dangerous permissions (SMS, Call, Contacts, Location, Mic, Camera, Storage)
  READ_SMS: {
    level: 'dangerous',
    domain: 'sms',
    rationale: 'Grants read access to stored SMS messages, including OTPs.',
  },
  RECEIVE_SMS: {
    level: 'dangerous',
    domain: 'sms',
    rationale: 'Allows intercepting incoming SMS broadcasts.',
  },
  SEND_SMS: {
    level: 'dangerous',
    domain: 'sms',
    rationale: 'Allows sending SMS messages, potentially incurring charges.',
  },
  RECEIVE_MMS: {
    level: 'dangerous',
    domain: 'sms',
    rationale: 'Allows monitoring incoming MMS messages.',
  },
  CALL_PHONE: {
    level: 'dangerous',
    domain: 'call',
    rationale: 'Allows initiating phone calls without user dialer confirmation.',
  },
  READ_CALL_LOG: {
    level: 'dangerous',
    domain: 'call',
    rationale: 'Grants access to incoming/outgoing call history.',
  },
  WRITE_CALL_LOG: {
    level: 'dangerous',
    domain: 'call',
    rationale: 'Allows modifying device call history.',
  },
  READ_PHONE_STATE: {
    level: 'dangerous',
    domain: 'call',
    rationale: 'Allows reading phone state and carrier/device identifiers.',
  },
  PROCESS_OUTGOING_CALLS: {
    level: 'dangerous',
    domain: 'call',
    rationale: 'Allows monitoring or redirecting outgoing phone calls.',
  },
  READ_CONTACTS: {
    level: 'dangerous',
    domain: 'contacts',
    rationale: 'Grants read access to the user address book.',
  },
  WRITE_CONTACTS: {
    level: 'dangerous',
    domain: 'contacts',
    rationale: 'Grants write access to user contacts.',
  },
  ACCESS_FINE_LOCATION: {
    level: 'dangerous',
    domain: 'location',
    rationale: 'Allows precise GPS location access.',
  },
  ACCESS_COARSE_LOCATION: {
    level: 'dangerous',
    domain: 'location',
    rationale: 'Allows approximate network-based location access.',
  },
  ACCESS_BACKGROUND_LOCATION: {
    level: 'dangerous',
    domain: 'location',
    rationale: 'Allows location access while app is in the background.',
  },
  RECORD_AUDIO: {
    level: 'dangerous',
    domain: 'microphone',
    rationale: 'Allows recording microphone audio.',
  },
  CAMERA: {
    level: 'dangerous',
    domain: 'camera',
    rationale: 'Allows capturing photos and video via device cameras.',
  },
  READ_EXTERNAL_STORAGE: {
    level: 'dangerous',
    domain: 'storage',
    rationale: 'Allows reading files on shared external storage.',
  },
  WRITE_EXTERNAL_STORAGE: {
    level: 'dangerous',
    domain: 'storage',
    rationale: 'Allows writing files to shared external storage.',
  },

  // Signature / Special permissions
  BIND_ACCESSIBILITY_SERVICE: {
    level: 'signature_or_special',
    domain: 'accessibility',
    rationale: 'Special accessibility service binding capable of reading screen UI and automating taps.',
  },
  SYSTEM_ALERT_WINDOW: {
    level: 'signature_or_special',
    domain: 'system_control',
    rationale: 'Special overlay permission allowing windows drawn above other apps.',
  },
  REQUEST_INSTALL_PACKAGES: {
    level: 'signature_or_special',
    domain: 'system_control',
    rationale: 'Special permission allowing app installation prompts for external APKs.',
  },
  QUERY_ALL_PACKAGES: {
    level: 'signature_or_special',
    domain: 'system_control',
    rationale: 'Allows querying inventory of all installed applications on the device.',
  },
  MANAGE_EXTERNAL_STORAGE: {
    level: 'signature_or_special',
    domain: 'storage',
    rationale: 'Special all-files access permission across shared device storage.',
  },
};

function shortPermissionName(fullPerm: string): string {
  const parts = fullPerm.split('.');
  return parts[parts.length - 1] || fullPerm;
}

export function classifyPermissions(permissions: string[]): {
  intelligence: PermissionIntelligenceResult;
  findings: AnalysisFinding[];
} {
  const uniquePerms = Array.from(new Set(permissions.map((p) => p.trim()).filter(Boolean)));

  const countsByLevel: Record<PermissionProtectionLevel, number> = {
    normal: 0,
    dangerous: 0,
    signature_or_special: 0,
    unknown_or_custom: 0,
  };
  const countsByDomain: Record<string, number> = {};
  const classified: ClassifiedPermission[] = [];

  for (const perm of uniquePerms) {
    const shortName = shortPermissionName(perm);
    const known = KNOWN_PERMISSIONS[shortName];
    const level: PermissionProtectionLevel = known
      ? known.level
      : perm.startsWith('android.permission.')
        ? 'normal'
        : 'unknown_or_custom';
    const domain: PermissionCapabilityDomain = known ? known.domain : 'other';
    const rationale = known
      ? known.rationale
      : perm.startsWith('android.permission.')
        ? 'Standard Android platform permission declared in manifest.'
        : 'Custom or vendor-defined permission declared in manifest.';

    countsByLevel[level]++;
    countsByDomain[domain] = (countsByDomain[domain] ?? 0) + 1;

    classified.push({
      permission: perm,
      short_name: shortName,
      protection_level: level,
      capability_domain: domain,
      grant_status: 'requested_in_manifest_not_runtime_verified',
      rationale,
    });
  }

  const shortSet = new Set(classified.map((c) => c.short_name));
  const combinations: PermissionCombinationAlert[] = [];
  const findings: AnalysisFinding[] = [];

  const hasInternet = shortSet.has('INTERNET');
  const smsPerms = ['READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'RECEIVE_MMS'].filter((p) =>
    shortSet.has(p),
  );

  // Evaluate contextual combinations rather than flagging single permissions as malware
  if (smsPerms.length >= 2 && hasInternet) {
    const alert: PermissionCombinationAlert = {
      combination_id: 'perm_combo_sms_network',
      title: 'Multiple SMS Permissions Combined with Internet Access',
      permissions_involved: [...smsPerms, 'INTERNET'],
      severity: 'high',
      confidence: 0.78,
      explanation:
        'Application requests multiple SMS capabilities alongside INTERNET access, enabling potential interception or transmission of SMS/OTP messages if invoked at runtime.',
    };
    combinations.push(alert);
    findings.push({
      finding_id: 'perm-combo-sms-network',
      category: 'permission_combination',
      title: alert.title,
      description: alert.explanation,
      severity: alert.severity,
      confidence: alert.confidence,
      evidence: alert.permissions_involved.map((p) => `Manifest uses-permission: ${p}`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Manifest declarations indicate requested permissions only; runtime grant status and actual SMS usage cannot be verified statically.',
    });
  } else if (smsPerms.length === 1 && hasInternet) {
    const alert: PermissionCombinationAlert = {
      combination_id: 'perm_combo_single_sms_network',
      title: 'Single SMS Permission Combined with Internet Access',
      permissions_involved: [smsPerms[0], 'INTERNET'],
      severity: 'medium',
      confidence: 0.62,
      explanation: `Application requests ${smsPerms[0]} alongside INTERNET. While this can appear in legitimate SMS OTP autofill or messaging apps, it warrants review of SMS handling logic.`,
    };
    combinations.push(alert);
    findings.push({
      finding_id: 'perm-combo-single-sms-network',
      category: 'permission_combination',
      title: alert.title,
      description: alert.explanation,
      severity: alert.severity,
      confidence: alert.confidence,
      evidence: alert.permissions_involved.map((p) => `Manifest uses-permission: ${p}`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'static_indicator',
      limitations:
        'A single SMS permission is insufficient to classify an application as malicious and is not runtime-granted until approved by the user.',
    });
  }

  if (
    shortSet.has('BIND_ACCESSIBILITY_SERVICE') &&
    (shortSet.has('SYSTEM_ALERT_WINDOW') || hasInternet)
  ) {
    const involved = ['BIND_ACCESSIBILITY_SERVICE'];
    if (shortSet.has('SYSTEM_ALERT_WINDOW')) involved.push('SYSTEM_ALERT_WINDOW');
    if (hasInternet) involved.push('INTERNET');
    const alert: PermissionCombinationAlert = {
      combination_id: 'perm_combo_accessibility_control',
      title: 'Accessibility Service Capability with Overlay or Network Access',
      permissions_involved: involved,
      severity: 'high',
      confidence: 0.8,
      explanation:
        'Combining Accessibility Service capability with overlay or network permissions can allow screen content inspection and automated UI interaction if enabled by the user.',
    };
    combinations.push(alert);
    findings.push({
      finding_id: 'perm-combo-accessibility-control',
      category: 'permission_combination',
      title: alert.title,
      description: alert.explanation,
      severity: alert.severity,
      confidence: alert.confidence,
      evidence: involved.map((p) => `Manifest permission: ${p}`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Accessibility tools and remote-support utilities legitimately use accessibility permissions; user activation in Android Settings is required.',
    });
  }

  if (shortSet.has('REQUEST_INSTALL_PACKAGES') && hasInternet) {
    const involved = ['REQUEST_INSTALL_PACKAGES', 'INTERNET'];
    const alert: PermissionCombinationAlert = {
      combination_id: 'perm_combo_package_install',
      title: 'Remote Package Installation Request Capability',
      permissions_involved: involved,
      severity: 'medium',
      confidence: 0.72,
      explanation:
        'Application requests permission to prompt APK installations alongside network access, which is used both by self-updating enterprise apps and malware droppers.',
    };
    combinations.push(alert);
    findings.push({
      finding_id: 'perm-combo-package-install',
      category: 'permission_combination',
      title: alert.title,
      description: alert.explanation,
      severity: alert.severity,
      confidence: alert.confidence,
      evidence: involved.map((p) => `Manifest permission: ${p}`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_heuristic_correlation',
      epistemic_status: 'static_indicator',
      limitations:
        'Does not prove unauthorized sideloading; Android still prompts the user before installing packages.',
    });
  }

  const dangerousList = classified.filter((c) => c.protection_level === 'dangerous');
  if (dangerousList.length > 0) {
    findings.push({
      finding_id: 'perm-summary-dangerous',
      category: 'permission',
      title: `${dangerousList.length} Dangerous Runtime Permission(s) Requested`,
      description: `Manifest declares ${dangerousList.length} Android dangerous permission(s) (${dangerousList
        .slice(0, 6)
        .map((d) => d.short_name)
        .join(', ')}${dangerousList.length > 6 ? ', ...' : ''}). Requesting dangerous permissions alone does not indicate malware.`,
      severity: dangerousList.length >= 6 ? 'medium' : 'info',
      confidence: 0.95,
      evidence: dangerousList.map((d) => `${d.permission} (${d.capability_domain})`),
      evidence_sources: ['AndroidManifest.xml'],
      detection_method: 'static_manifest_inspection',
      epistemic_status: 'static_indicator',
      limitations:
        'Static inspection observes manifest declarations only and cannot determine whether the user grants these permissions at runtime.',
    });
  }

  return {
    intelligence: {
      total_requested: classified.length,
      counts_by_level: countsByLevel,
      counts_by_domain: countsByDomain,
      classified_permissions: classified,
      suspicious_combinations: combinations,
      runtime_grant_note:
        'All manifest permissions listed here are static declarations. Android runtime approval status cannot be observed without dynamic execution.',
    },
    findings,
  };
}
