"""Django forms for validating dashboard user actions."""

from django import forms

from monitoring.models import Device


class DeviceReviewForm(forms.Form):
    label = forms.CharField(max_length=100, required=False)
    trust_status = forms.ChoiceField(choices=Device.TrustStatus.choices)

    def clean_label(self) -> str:
        return (self.cleaned_data.get("label") or "").strip()
