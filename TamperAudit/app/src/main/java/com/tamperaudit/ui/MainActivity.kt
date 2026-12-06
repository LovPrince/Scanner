package com.tamperaudit.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.Toast
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.button.MaterialButton
import com.tamperaudit.R
import com.tamperaudit.databinding.ActivityMainBinding
import com.tamperaudit.model.ReportFormatter
import com.tamperaudit.model.RiskLevel
import com.tamperaudit.model.RiskSummary
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val viewModel: ScanViewModel by viewModels()
    private val adapter = CheckAdapter()
    private var latestDoneState: ScanState.Done? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val meta = ReportFormatter.currentDeviceMeta()
        binding.tvDeviceMeta.text = "${meta.manufacturer} ${meta.model} · Android ${meta.androidVersion} (API ${meta.apiLevel})"

        binding.rvChecks.layoutManager = LinearLayoutManager(this)
        binding.rvChecks.adapter = adapter

        binding.btnScan.setOnClickListener {
            viewModel.startScan()
        }

        binding.btnShare.setOnClickListener {
            val done = latestDoneState ?: return@setOnClickListener
            val report = ReportFormatter.formatTextReport(done.results, done.summary)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "TamperAudit Report - ${done.summary.riskLevel.label}")
                putExtra(Intent.EXTRA_TEXT, report)
            }
            startActivity(Intent.createChooser(intent, "Share Audit Report"))
        }

        binding.btnCopyJson.setOnClickListener {
            val done = latestDoneState ?: return@setOnClickListener
            val json = ReportFormatter.formatJsonReport(done.results, done.summary)
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("TamperAudit JSON", json))
            Toast.makeText(this, "JSON report copied to clipboard", Toast.LENGTH_SHORT).show()
        }

        binding.btnFilterAll.setOnClickListener { viewModel.setFilter(StatusFilter.ALL) }
        binding.btnFilterFail.setOnClickListener { viewModel.setFilter(StatusFilter.FAIL) }
        binding.btnFilterWarn.setOnClickListener { viewModel.setFilter(StatusFilter.WARN) }
        binding.btnFilterPass.setOnClickListener { viewModel.setFilter(StatusFilter.PASS) }

        binding.btnToggleExpand.setOnClickListener {
            val done = latestDoneState ?: return@setOnClickListener
            val ids = done.filteredResults.map { it.id }
            if (adapter.areAnyExpanded(ids)) {
                adapter.collapseAll()
                binding.btnToggleExpand.text = "EXPAND ALL"
            } else {
                adapter.expandAll(ids)
                binding.btnToggleExpand.text = "COLLAPSE ALL"
            }
        }

        binding.etSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                viewModel.setSearchQuery(s?.toString().orEmpty())
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        lifecycleScope.launch {
            viewModel.state.collectLatest { state ->
                when (state) {
                    is ScanState.Idle -> showIdle()
                    is ScanState.Scanning -> showScanning()
                    is ScanState.Done -> {
                        latestDoneState = state
                        val items = buildListItems(state.filteredResults)
                        adapter.submitList(items)
                        showDone(state)
                    }
                    is ScanState.Error -> showError(state.message)
                }
            }
        }
    }

    private fun showIdle() {
        binding.tvRiskLevel.text = "TAMPER AUDIT"
        binding.tvRiskLevel.setTextColor(Color.parseColor("#00E5FF"))
        binding.tvRiskDetail.text = "Tap Scan to begin"
        binding.progressBar.visibility = View.GONE
        binding.tvStats.visibility = View.GONE
        binding.btnShare.visibility = View.GONE
        binding.btnCopyJson.visibility = View.GONE
        binding.llFilterBar.visibility = View.GONE
        binding.tvEmptyFilter.visibility = View.GONE
        binding.btnScan.text = "RUN SCAN"
        binding.btnScan.isEnabled = true
    }

    private fun showScanning() {
        binding.tvRiskLevel.text = "SCANNING..."
        binding.tvRiskLevel.setTextColor(Color.parseColor("#FFB300"))
        binding.tvRiskDetail.text = "Running 13 detector suites (Java + Native C++ + Isolated IPC) in parallel"
        binding.progressBar.visibility = View.VISIBLE
        binding.tvStats.visibility = View.GONE
        binding.btnShare.visibility = View.GONE
        binding.btnCopyJson.visibility = View.GONE
        binding.llFilterBar.visibility = View.GONE
        binding.tvEmptyFilter.visibility = View.GONE
        binding.btnScan.text = "SCANNING..."
        binding.btnScan.isEnabled = false
    }

    private fun showDone(state: ScanState.Done) {
        val summary: RiskSummary = state.summary
        val riskLevel: RiskLevel = summary.riskLevel
        binding.tvRiskLevel.text = riskLevel.label.uppercase()
        binding.tvRiskLevel.setTextColor(Color.parseColor(riskLevel.colorHex))
        binding.tvRiskDetail.text = "Device integrity score: ${summary.score}% · ${summary.scanDurationMs}ms"
        binding.progressBar.visibility = View.GONE
        binding.tvStats.visibility = View.VISIBLE
        val unsupportedSuffix = if (summary.unsupported > 0) "  · ${summary.unsupported} n/a" else ""
        binding.tvStats.text =
            "✓ ${summary.passed} passed  ⚠ ${summary.warned} warned  ✗ ${summary.failed} failed$unsupportedSuffix"

        binding.btnScan.text = "RESCAN"
        binding.btnScan.isEnabled = true
        binding.btnShare.visibility = View.VISIBLE
        binding.btnCopyJson.visibility = View.VISIBLE
        binding.llFilterBar.visibility = View.VISIBLE

        binding.btnFilterAll.text = "ALL (${summary.totalChecks})"
        binding.btnFilterFail.text = "FAIL (${summary.failed})"
        binding.btnFilterWarn.text = "WARN (${summary.warned})"
        binding.btnFilterPass.text = "PASS (${summary.passed})"

        styleFilterButton(binding.btnFilterAll, state.filter == StatusFilter.ALL, R.color.color_accent)
        styleFilterButton(binding.btnFilterFail, state.filter == StatusFilter.FAIL, R.color.color_fail)
        styleFilterButton(binding.btnFilterWarn, state.filter == StatusFilter.WARN, R.color.color_warn)
        styleFilterButton(binding.btnFilterPass, state.filter == StatusFilter.PASS, R.color.color_pass)

        val ids = state.filteredResults.map { it.id }
        binding.btnToggleExpand.text = if (adapter.areAnyExpanded(ids)) "COLLAPSE ALL" else "EXPAND ALL"
        binding.tvEmptyFilter.visibility = if (state.filteredResults.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun styleFilterButton(button: MaterialButton, selected: Boolean, activeColorRes: Int) {
        val activeColor = ContextCompat.getColor(this, activeColorRes)
        val dimColor = ContextCompat.getColor(this, R.color.color_text_dim)
        val dividerColor = ContextCompat.getColor(this, R.color.color_divider)
        val surfaceColor = ContextCompat.getColor(this, R.color.color_surface)
        if (selected) {
            button.setTextColor(activeColor)
            button.strokeColor = ColorStateList.valueOf(activeColor)
            button.backgroundTintList = ColorStateList.valueOf(surfaceColor)
        } else {
            button.setTextColor(dimColor)
            button.strokeColor = ColorStateList.valueOf(dividerColor)
            button.backgroundTintList = ColorStateList.valueOf(Color.TRANSPARENT)
        }
    }

    private fun showError(msg: String) {
        binding.tvRiskLevel.text = "ERROR"
        binding.tvRiskLevel.setTextColor(Color.parseColor("#FF3B5C"))
        binding.tvRiskDetail.text = msg
        binding.progressBar.visibility = View.GONE
        binding.btnScan.text = "RETRY"
        binding.btnScan.isEnabled = true
    }
}
