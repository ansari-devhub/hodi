"""API views for Hodi scan ingestion."""

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from monitoring.authentication import AgentApiKeyAuthentication, IsAuthenticatedAgent
from monitoring.serializers import ScanIngestionSerializer
from monitoring.services import ingest_scan


def _max_body_bytes() -> int:
    return int(getattr(settings, "DATA_UPLOAD_MAX_MEMORY_SIZE", 131_072))


class ScanIngestionView(APIView):
    authentication_classes = [AgentApiKeyAuthentication]
    permission_classes = [IsAuthenticatedAgent]

    def post(self, request):
        max_bytes = _max_body_bytes()
        raw_content_length = request.META.get("CONTENT_LENGTH")
        if raw_content_length:
            try:
                if int(raw_content_length) > max_bytes:
                    return Response(
                        {"detail": "Request payload too large."},
                        status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    )
            except ValueError:
                return Response(
                    {"detail": "Invalid Content-Length header."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        try:
            body_length = len(request.body)
        except RequestDataTooBig:
            return Response(
                {"detail": "Request payload too large."},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )

        if body_length > max_bytes:
            return Response(
                {"detail": "Request payload too large."},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )

        serializer = ScanIngestionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        result = ingest_scan(
            agent=request.auth,
            scan_id=serializer.validated_data["scan_id"],
            scanned_at=serializer.validated_data["scanned_at"],
            devices=serializer.validated_data["devices"],
        )

        response_status = status.HTTP_200_OK if result.duplicate else status.HTTP_201_CREATED
        return Response(
            {
                "scan_id": str(result.scan_id),
                "status": "duplicate" if result.duplicate else "accepted",
                "was_baseline": result.was_baseline,
                "devices_processed": result.devices_processed,
                "new_devices": result.new_devices,
                "alerts_created": result.alerts_created,
            },
            status=response_status,
        )
