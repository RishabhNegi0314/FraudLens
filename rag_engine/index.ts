import type { ModuleReadiness } from '../apk_analyzer/index';

export * from './contextBuilder';

export function getRagEngineStatus(): ModuleReadiness {
  return {
    module: 'rag_engine',
    stage: 'Stage 6',
    ready: false,
    mode: 'pending_stage',
    summary:
      'Structured threat-intelligence query builder ready (Stage 4); Gemini embedding ingestion & vector retrieval scheduled for Stage 6.',
  };
}
