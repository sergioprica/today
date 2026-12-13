import re
from datetime import date

import streamlit as st

from web_app import profile_service


st.title("Mis datos personales y de salud")

user_profile = st.session_state.get("authenticated_user")
if not isinstance(user_profile, dict) or not isinstance(
    user_profile.get("user_id"), int
):
    st.warning("Inicia sesión para gestionar tus datos.")
    st.stop()

user_id = user_profile["user_id"]
personal = profile_service.get_personal_information(user_id)
health = profile_service.get_health_information(user_id)

st.caption(
    "Teléfono, número de documento, fecha y dirección, además de todos los campos "
    "de salud, se cifran antes de guardarse. Tipo de documento, ciudad y país se "
    "guardan según el esquema actual. Solo puedes gestionar los datos de tu cuenta."
)

st.subheader("Información personal (PII)")
with st.form("personal-information"):
    phone = st.text_input("Teléfono", value=personal.get("phone", ""))
    document_type = st.text_input(
        "Tipo de documento", max_chars=30, value=personal.get("document_type", "")
    )
    document_number = st.text_input(
        "Número de documento", value=personal.get("document_number", "")
    )
    birth_date = st.text_input(
        "Fecha de nacimiento (AAAA-MM-DD)", value=personal.get("birth_date", "")
    )
    address = st.text_area("Dirección", value=personal.get("address", ""))
    city = st.text_input("Ciudad", max_chars=100, value=personal.get("city", ""))
    country = st.text_input("País", max_chars=100, value=personal.get("country", ""))
    save_personal = st.form_submit_button("Guardar datos personales")

if save_personal:
    birth_date_value = birth_date.strip()
    try:
        if birth_date_value:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", birth_date_value):
                raise ValueError
            date.fromisoformat(birth_date_value)
    except ValueError:
        st.error("La fecha de nacimiento debe ser válida y tener el formato AAAA-MM-DD.")
    else:
        profile_service.save_personal_information(
            user_id,
            {
                "phone": phone.strip(),
                "document_type": document_type.strip(),
                "document_number": document_number.strip(),
                "birth_date": birth_date_value,
                "address": address.strip(),
                "city": city.strip(),
                "country": country.strip(),
            },
        )
        st.success("Datos personales guardados.")

st.divider()
st.subheader("Información de salud (PHI)")
with st.form("health-information"):
    medical_record_number = st.text_input(
        "Número de expediente médico",
        value=health.get("medical_record_number", ""),
    )
    health_condition = st.text_area(
        "Condiciones de salud", value=health.get("health_condition", "")
    )
    medication = st.text_area("Medicamentos", value=health.get("medication", ""))
    insurance_number = st.text_input(
        "Número de seguro médico", value=health.get("insurance_number", "")
    )
    save_health = st.form_submit_button("Guardar datos de salud")

if save_health:
    profile_service.save_health_information(
        user_id,
        {
            "medical_record_number": medical_record_number.strip(),
            "health_condition": health_condition.strip(),
            "medication": medication.strip(),
            "insurance_number": insurance_number.strip(),
        },
    )
    st.success("Datos de salud guardados.")
