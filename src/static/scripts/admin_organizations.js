"use strict";
/* global DataTable, _post:readable, BASE_URL:readable, reload:readable, jdenticon:readable */

function deleteOrganization(event) {
    event.preventDefault();
    event.stopPropagation();
    const org_uuid = event.target.dataset.vwOrgUuid;
    const org_name = event.target.dataset.vwOrgName;
    const billing_email = event.target.dataset.vwBillingEmail;
    if (!org_uuid) {
        alert("Required parameters not found!");
        return false;
    }

    // First make sure the user wants to delete this organization
    const continueDelete = confirm(`WARNING: All data of this organization (${org_name}) will be lost!\nMake sure you have a backup, this cannot be undone!`);
    if (continueDelete == true) {
        const input_org_uuid = prompt(`To delete the organization "${org_name} (${billing_email})", please type the organization uuid below.`);
        if (input_org_uuid != null) {
            if (input_org_uuid == org_uuid) {
                _post(`${BASE_URL}/admin/organizations/${org_uuid}/delete`,
                    "Organization deleted correctly",
                    "Error deleting organization"
                );
            } else {
                alert("Wrong organization uuid, please try again");
            }
        }
    }
}

// The types of the policies, see `OrgPolicyType`
const SESSION_TIMEOUT = 9;
const REMOVE_EXPORT = 10;

// What has to be confirmed in Bitwarden's web vault
const SESSION_TIMEOUT_WARNINGS = {
    "never": "Are you certain you want to allow a maximum timeout of \"Never\" for all members?\n\nThis option will save your members' encryption keys on their devices. If you choose this option, ensure that their devices are adequately protected.",
    "onSystemLock": "\"System lock\" will only apply to the browser and desktop app\n\nThe mobile and web app will use \"on app restart\" as their maximum allowed timeout, since the option is not supported.",
};

const orgPoliciesDialog = document.getElementById("orgPoliciesDialog");
const sessionTimeoutForm = document.getElementById("sessionTimeoutForm");
const removeExportForm = document.getElementById("removeExportForm");

// Fill the forms with the policies of the organization
orgPoliciesDialog.addEventListener("show.bs.modal", function (event) {
    const { vwOrgUuid, vwOrgName, vwOrgPolicies } = event.relatedTarget.dataset;
    const policies = JSON.parse(vwOrgPolicies);
    const sessionTimeout = policies.find(policy => policy.type === SESSION_TIMEOUT);
    const minutes = sessionTimeout?.data?.minutes ?? 480;

    orgPoliciesDialog.dataset.vwOrgUuid = vwOrgUuid;
    document.getElementById("orgPoliciesDialogOrgName").textContent = vwOrgName;

    const fields = sessionTimeoutForm.elements;
    fields.enabled.checked = sessionTimeout?.enabled ?? false;
    // Without a type, the timeout is a custom one
    fields.type.value = sessionTimeout?.data?.type ?? "custom";
    fields.hours.value = Math.floor(minutes / 60);
    fields.minutes.value = minutes % 60;
    fields.action.value = sessionTimeout?.data?.action ?? "";
    updateSessionTimeoutForm();

    removeExportForm.elements.enabled.checked = policies.some(policy => policy.type === REMOVE_EXPORT && policy.enabled);
});

// Only a custom timeout has a duration, of at least one minute
function updateSessionTimeoutForm() {
    const fields = sessionTimeoutForm.elements;
    fields.custom.hidden = fields.custom.disabled = fields.type.value !== "custom";
    fields.minutes.min = Number(fields.hours.value) === 0 ? 1 : 0;
}

function savePolicy(type, enabled, data) {
    _post(`${BASE_URL}/admin/organizations/${orgPoliciesDialog.dataset.vwOrgUuid}/policies/${type}`,
        "Policy saved correctly",
        "Error saving policy",
        JSON.stringify({ enabled, data }),
        true,
        false // Keep the dialog open if the policy is refused
    );
}

function saveSessionTimeout(event) {
    event.preventDefault();
    const fields = sessionTimeoutForm.elements;
    const type = fields.type.value;
    if (fields.enabled.checked && type in SESSION_TIMEOUT_WARNINGS && !confirm(SESSION_TIMEOUT_WARNINGS[type])) {
        return;
    }
    savePolicy(SESSION_TIMEOUT, fields.enabled.checked, {
        type,
        // The iOS app ignores the policy without minutes, whatever its type
        minutes: type === "custom" ? fields.hours.valueAsNumber * 60 + fields.minutes.valueAsNumber : 480,
        action: fields.action.value || null,
    });
}

function saveRemoveExport(event) {
    event.preventDefault();
    savePolicy(REMOVE_EXPORT, removeExportForm.elements.enabled.checked, null);
}

function initActions() {
    document.querySelectorAll("button[vw-delete-organization]").forEach(btn => {
        btn.addEventListener("click", deleteOrganization);
    });

    if (jdenticon) {
        jdenticon();
    }
}

// onLoad events
document.addEventListener("DOMContentLoaded", (/*event*/) => {
    const columnCount = document.getElementById("orgs-table").querySelectorAll("thead th").length;
    new DataTable("#orgs-table", {
        "drawCallback": function () {
            initActions();
        },
        "stateSave": true,
        "responsive": true,
        "lengthMenu": [
            [-1, 5, 10, 25, 50],
            ["All", 5, 10, 25, 50]
        ],
        "pageLength": -1, // Default show all
        "columnDefs": [{
            "targets": [columnCount - 2, columnCount - 1], // Do not include the last two columns into the search/order features
            "searchable": false,
            "orderable": false
        }]
    });

    // Add click events for organization actions
    initActions();

    sessionTimeoutForm.addEventListener("input", updateSessionTimeoutForm);
    sessionTimeoutForm.addEventListener("submit", saveSessionTimeout);
    removeExportForm.addEventListener("submit", saveRemoveExport);

    const btnReload = document.getElementById("reload");
    if (btnReload) {
        btnReload.addEventListener("click", reload);
    }
});
