package com.tamperaudit.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.tamperaudit.detectors.ScanEngine
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import com.tamperaudit.model.RiskSummary
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

enum class StatusFilter { ALL, FAIL, WARN, PASS }

sealed class ScanState {
    object Idle : ScanState()
    object Scanning : ScanState()
    data class Done(
        val results: List<CheckResult>,
        val filteredResults: List<CheckResult>,
        val summary: RiskSummary,
        val filter: StatusFilter,
        val query: String
    ) : ScanState()
    data class Error(val message: String) : ScanState()
}

class ScanViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<ScanState>(ScanState.Idle)
    val state: StateFlow<ScanState> = _state

    private var lastResults: List<CheckResult> = emptyList()
    private var lastSummary: RiskSummary? = null
    private var currentFilter: StatusFilter = StatusFilter.ALL
    private var currentQuery: String = ""

    fun startScan() {
        if (_state.value is ScanState.Scanning) return
        _state.value = ScanState.Scanning
        viewModelScope.launch {
            runCatching {
                val startNs = System.nanoTime()
                val results = ScanEngine.runAll(getApplication())
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                val summary = ScanEngine.buildSummary(results).copy(scanDurationMs = elapsedMs)
                lastResults = results
                lastSummary = summary
                emitDoneState()
            }.onFailure {
                _state.value = ScanState.Error(it.message ?: "Unknown error")
            }
        }
    }

    fun setFilter(filter: StatusFilter) {
        if (currentFilter == filter) return
        currentFilter = filter
        emitDoneState()
    }

    fun setSearchQuery(query: String) {
        if (currentQuery == query) return
        currentQuery = query
        emitDoneState()
    }

    private fun emitDoneState() {
        val summary = lastSummary ?: return
        val filtered = filterResults(lastResults, currentFilter, currentQuery)
        _state.value = ScanState.Done(
            results = lastResults,
            filteredResults = filtered,
            summary = summary,
            filter = currentFilter,
            query = currentQuery
        )
    }

    companion object {
        internal fun filterResults(
            results: List<CheckResult>,
            filter: StatusFilter,
            query: String
        ): List<CheckResult> {
            val trimmed = query.trim()
            return results.filter { r ->
                val statusMatch = when (filter) {
                    StatusFilter.ALL -> true
                    StatusFilter.FAIL -> r.status == CheckStatus.FAIL
                    StatusFilter.WARN -> r.status == CheckStatus.WARN
                    StatusFilter.PASS -> r.status == CheckStatus.PASS
                }
                val queryMatch = if (trimmed.isEmpty()) {
                    true
                } else {
                    r.name.contains(trimmed, ignoreCase = true) ||
                        r.category.displayName.contains(trimmed, ignoreCase = true) ||
                        r.source.contains(trimmed, ignoreCase = true) ||
                        r.detail.contains(trimmed, ignoreCase = true) ||
                        r.findings.any { it.contains(trimmed, ignoreCase = true) }
                }
                statusMatch && queryMatch
            }
        }
    }
}
