package com.tamperaudit.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.tamperaudit.R
import com.tamperaudit.model.CheckCategory
import com.tamperaudit.model.CheckResult
import com.tamperaudit.model.CheckStatus
import com.tamperaudit.model.RemediationGuide

sealed class ListItem {
    data class Header(val category: CheckCategory, val passCount: Int, val totalCount: Int) : ListItem()
    data class Row(val result: CheckResult) : ListItem()
}

class CheckAdapter : ListAdapter<ListItem, RecyclerView.ViewHolder>(ItemDiff()) {

    companion object {
        const val TYPE_HEADER = 0
        const val TYPE_ROW = 1
    }

    private val expandedIds = mutableSetOf<String>()

    fun expandAll(ids: Collection<String>) {
        expandedIds.addAll(ids)
        notifyDataSetChanged()
    }

    fun collapseAll() {
        expandedIds.clear()
        notifyDataSetChanged()
    }

    fun areAnyExpanded(ids: Collection<String>): Boolean = ids.any { it in expandedIds }

    override fun getItemViewType(position: Int) = when (getItem(position)) {
        is ListItem.Header -> TYPE_HEADER
        is ListItem.Row -> TYPE_ROW
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        return if (viewType == TYPE_HEADER) {
            HeaderVH(inflater.inflate(R.layout.item_category_header, parent, false))
        } else {
            RowVH(inflater.inflate(R.layout.item_check_row, parent, false))
        }
    }

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        when (val item = getItem(position)) {
            is ListItem.Header -> (holder as HeaderVH).bind(item)
            is ListItem.Row -> (holder as RowVH).bind(item.result, expandedIds) {
                val id = item.result.id
                if (expandedIds.contains(id)) expandedIds.remove(id) else expandedIds.add(id)
                val pos = holder.bindingAdapterPosition
                if (pos != RecyclerView.NO_POSITION) {
                    notifyItemChanged(pos)
                }
            }
        }
    }

    inner class HeaderVH(view: View) : RecyclerView.ViewHolder(view) {
        private val tvName: TextView = view.findViewById(R.id.tvCategoryName)
        private val tvCount: TextView = view.findViewById(R.id.tvCategoryCount)

        fun bind(header: ListItem.Header) {
            tvName.text = header.category.displayName
            tvCount.text = "${header.passCount}/${header.totalCount} passed"
        }
    }

    inner class RowVH(view: View) : RecyclerView.ViewHolder(view) {
        private val ivStatus: ImageView = view.findViewById(R.id.ivStatus)
        private val tvName: TextView = view.findViewById(R.id.tvCheckName)
        private val tvSource: TextView = view.findViewById(R.id.tvSource)
        private val tvDetail: TextView = view.findViewById(R.id.tvDetail)
        private val llFindings: LinearLayout = view.findViewById(R.id.llFindings)
        private val tvFindings: TextView = view.findViewById(R.id.tvFindings)
        private val tvRemediation: TextView = view.findViewById(R.id.tvRemediation)

        fun bind(result: CheckResult, expanded: Set<String>, toggle: () -> Unit) {
            tvName.text = result.name
            tvSource.text = result.source

            val ctx = itemView.context
            val (iconRes, colorRes) = when (result.status) {
                CheckStatus.PASS -> Pair(R.drawable.ic_pass, R.color.color_pass)
                CheckStatus.FAIL -> Pair(R.drawable.ic_fail, R.color.color_fail)
                CheckStatus.WARN -> Pair(R.drawable.ic_warn, R.color.color_warn)
                CheckStatus.RUNNING -> Pair(R.drawable.ic_running, R.color.color_text_dim)
                CheckStatus.UNSUPPORTED -> Pair(R.drawable.ic_unsupported, R.color.color_text_dim)
            }
            ivStatus.setImageResource(iconRes)
            ivStatus.setColorFilter(ctx.getColor(colorRes))

            tvDetail.text = result.detail
            val isExpanded = expanded.contains(result.id)
            tvDetail.visibility = if (isExpanded) View.VISIBLE else View.GONE

            if (result.findings.isNotEmpty()) {
                llFindings.visibility = if (isExpanded) View.VISIBLE else View.GONE
                tvFindings.text = result.findings.joinToString("\n") { "• $it" }
                val findingsColor = when (result.status) {
                    CheckStatus.FAIL -> R.color.color_fail
                    CheckStatus.WARN -> R.color.color_warn
                    else -> R.color.color_text_dim
                }
                tvFindings.setTextColor(ctx.getColor(findingsColor))
            } else {
                llFindings.visibility = View.GONE
            }

            val tip = if (result.status == CheckStatus.FAIL || result.status == CheckStatus.WARN) {
                RemediationGuide.forCheck(result)
            } else {
                ""
            }
            if (isExpanded && tip.isNotEmpty()) {
                tvRemediation.visibility = View.VISIBLE
                tvRemediation.text = "Tip: $tip"
            } else {
                tvRemediation.visibility = View.GONE
            }

            itemView.setOnClickListener { toggle() }
        }
    }

    class ItemDiff : DiffUtil.ItemCallback<ListItem>() {
        override fun areItemsTheSame(a: ListItem, b: ListItem) = when {
            a is ListItem.Header && b is ListItem.Header -> a.category == b.category
            a is ListItem.Row && b is ListItem.Row -> a.result.id == b.result.id
            else -> false
        }

        override fun areContentsTheSame(a: ListItem, b: ListItem) = a == b
    }
}

fun buildListItems(results: List<CheckResult>): List<ListItem> {
    val grouped = results.groupBy { it.category }
    return CheckCategory.values()
        .filter { grouped.containsKey(it) }
        .flatMap { cat ->
            val catResults = grouped[cat] ?: emptyList()
            val passed = catResults.count { it.status == CheckStatus.PASS }
            listOf(ListItem.Header(cat, passed, catResults.size)) +
                catResults.map { ListItem.Row(it) }
        }
}
