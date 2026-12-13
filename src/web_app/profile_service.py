"""Lectura y persistencia cifrada de datos personales y de salud."""

from web_app import security
from web_app.database import get_connection

PII_ENCRYPTED_FIELDS = ("phone", "document_number", "birth_date", "address")
PHI_ENCRYPTED_FIELDS = (
    "medical_record_number",
    "health_condition",
    "medication",
    "insurance_number",
)


def _encrypt_fields(
    table: str, fields: tuple[str, ...], user_id: int, values: dict[str, str]
) -> dict[str, bytes | None]:
    encrypted: dict[str, bytes | None] = {}
    for field in fields:
        ciphertext, nonce = security.encrypt_optional(
            values.get(field, ""),
            security.field_context(table, field, user_id),
        )
        encrypted[f"{field}_ciphertext"] = ciphertext
        encrypted[f"{field}_nonce"] = nonce
    return encrypted


def _decrypt_fields(
    row: dict, table: str, fields: tuple[str, ...], user_id: int
) -> dict[str, str]:
    values = {}
    for field in fields:
        values[field] = security.decrypt_optional(
            row[f"{field}_ciphertext"],
            row[f"{field}_nonce"],
            security.field_context(table, field, user_id),
        ) or ""
    return values


def get_personal_information(user_id: int) -> dict[str, str]:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT phone_ciphertext, phone_nonce, document_type,
                   document_number_ciphertext, document_number_nonce,
                   birth_date_ciphertext, birth_date_nonce,
                   address_ciphertext, address_nonce, city, country
            FROM user_pii
            WHERE user_id = %s
            """,
            (user_id,),
        ).fetchone()

    if row is None:
        return {}
    return {
        **_decrypt_fields(row, "user_pii", PII_ENCRYPTED_FIELDS, user_id),
        "document_type": row["document_type"] or "",
        "city": row["city"] or "",
        "country": row["country"] or "",
    }


def save_personal_information(user_id: int, values: dict[str, str]) -> None:
    encrypted = _encrypt_fields("user_pii", PII_ENCRYPTED_FIELDS, user_id, values)
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO user_pii (
                user_id, phone_ciphertext, phone_nonce, document_type,
                document_number_ciphertext, document_number_nonce,
                birth_date_ciphertext, birth_date_nonce,
                address_ciphertext, address_nonce, city, country
            )
            VALUES (
                %(user_id)s, %(phone_ciphertext)s, %(phone_nonce)s, %(document_type)s,
                %(document_number_ciphertext)s, %(document_number_nonce)s,
                %(birth_date_ciphertext)s, %(birth_date_nonce)s,
                %(address_ciphertext)s, %(address_nonce)s, %(city)s, %(country)s
            )
            ON CONFLICT (user_id) DO UPDATE SET
                phone_ciphertext = EXCLUDED.phone_ciphertext,
                phone_nonce = EXCLUDED.phone_nonce,
                document_type = EXCLUDED.document_type,
                document_number_ciphertext = EXCLUDED.document_number_ciphertext,
                document_number_nonce = EXCLUDED.document_number_nonce,
                birth_date_ciphertext = EXCLUDED.birth_date_ciphertext,
                birth_date_nonce = EXCLUDED.birth_date_nonce,
                address_ciphertext = EXCLUDED.address_ciphertext,
                address_nonce = EXCLUDED.address_nonce,
                city = EXCLUDED.city,
                country = EXCLUDED.country
            """,
            {
                "user_id": user_id,
                **encrypted,
                "document_type": values.get("document_type", "") or None,
                "city": values.get("city", "") or None,
                "country": values.get("country", "") or None,
            },
        )


def get_health_information(user_id: int) -> dict[str, str]:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT health_record_id, medical_record_number_ciphertext,
                   medical_record_number_nonce, health_condition_ciphertext,
                   health_condition_nonce, medication_ciphertext, medication_nonce,
                   insurance_number_ciphertext, insurance_number_nonce
            FROM health_information
            WHERE user_id = %s
            ORDER BY updated_at DESC, health_record_id DESC
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()

    if row is None:
        return {}
    return _decrypt_fields(row, "health_information", PHI_ENCRYPTED_FIELDS, user_id)


def save_health_information(user_id: int, values: dict[str, str]) -> None:
    encrypted = _encrypt_fields(
        "health_information", PHI_ENCRYPTED_FIELDS, user_id, values
    )
    with get_connection() as connection:
        connection.execute(
            "SELECT user_id FROM users WHERE user_id = %s FOR UPDATE",
            (user_id,),
        )
        current = connection.execute(
            """
            SELECT health_record_id
            FROM health_information
            WHERE user_id = %s
            ORDER BY updated_at DESC, health_record_id DESC
            LIMIT 1
            FOR UPDATE
            """,
            (user_id,),
        ).fetchone()
        if current is None:
            connection.execute(
                """
                INSERT INTO health_information (
                    user_id, medical_record_number_ciphertext, medical_record_number_nonce,
                    health_condition_ciphertext, health_condition_nonce,
                    medication_ciphertext, medication_nonce,
                    insurance_number_ciphertext, insurance_number_nonce
                )
                VALUES (
                    %(user_id)s, %(medical_record_number_ciphertext)s,
                    %(medical_record_number_nonce)s, %(health_condition_ciphertext)s,
                    %(health_condition_nonce)s, %(medication_ciphertext)s,
                    %(medication_nonce)s, %(insurance_number_ciphertext)s,
                    %(insurance_number_nonce)s
                )
                """,
                {"user_id": user_id, **encrypted},
            )
        else:
            connection.execute(
                """
                UPDATE health_information SET
                    medical_record_number_ciphertext = %(medical_record_number_ciphertext)s,
                    medical_record_number_nonce = %(medical_record_number_nonce)s,
                    health_condition_ciphertext = %(health_condition_ciphertext)s,
                    health_condition_nonce = %(health_condition_nonce)s,
                    medication_ciphertext = %(medication_ciphertext)s,
                    medication_nonce = %(medication_nonce)s,
                    insurance_number_ciphertext = %(insurance_number_ciphertext)s,
                    insurance_number_nonce = %(insurance_number_nonce)s
                WHERE health_record_id = %(health_record_id)s AND user_id = %(user_id)s
                """,
                {
                    "user_id": user_id,
                    "health_record_id": current["health_record_id"],
                    **encrypted,
                },
            )
