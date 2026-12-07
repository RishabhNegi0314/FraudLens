export * from './types';
export * from './analysisTypes';
export * from './zipReader';
export * from './axmlParser';
export * from './dexInspector';
export * from './certInspector';
export * from './extractor';
export * from './static/permissionAnalyzer';
export * from './static/apiAnalyzer';
export * from './static/componentAnalyzer';
export * from './static/urlAnalyzer';
export * from './static/obfuscationAnalyzer';
export * from './static/correlationEngine';
export * from './static/staticAnalyzer';
export * from './dynamic/dynamicAnalyzer';

export interface ModuleReadiness {
  module: string;
  stage: string;
  ready: boolean;
  mode: 'active' | 'pending_stage';
  summary: string;
}

export function getApkAnalyzerStatus(): ModuleReadiness {
  return {
    module: 'apk_analyzer',
    stage: 'Stage 3',
    ready: true,
    mode: 'active',
    summary:
      'APK extraction, static analyzers (permissions, APIs, components, URLs, obfuscation, correlation), and dynamic report importer active.',
  };
}
