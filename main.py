import os
import datetime
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, field_validator
import bcrypt
import jwt
from dotenv import load_dotenv

# Load cấu hình từ file .env
load_dotenv()

MEDCARE_SECRET_KEY = os.getenv("MEDCARE_SECRET_KEY")
if not MEDCARE_SECRET_KEY:
    raise ValueError("Lỗi: Chưa cấu hình MEDCARE_SECRET_KEY!")
ALGORITHM = os.getenv("ALGORITHM", "HS256")

app = FastAPI(title="MedCare E-Prescription API")
security = HTTPBearer()

db_staff = {}

# --- Các Pydantic Models định nghĩa dữ liệu đầu vào ---
class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str

    @field_validator('role')
    def validate_role(cls, v):
        if v not in ["doctor", "pharmacist"]:
            raise ValueError('Role chỉ được phép là "doctor" hoặc "pharmacist"')
        return v

class LoginRequest(BaseModel):
    username: str
    password: str

# --- Hàm Dependency: Xác thực và giải mã JWT ---
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        # Giải mã token và kiểm tra chữ ký, thời hạn
        payload = jwt.decode(token, MEDCARE_SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token đã hết hạn. Vui lòng đăng nhập lại.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ hoặc đã bị giả mạo.")


@app.post("/api/v1/medical/register", summary="Đăng ký tài khoản (Bác sĩ/Dược sĩ)")
def register(staff: RegisterRequest):
    if staff.username in db_staff:
        raise HTTPException(status_code=400, detail="Tài khoản đã tồn tại.")
    
    # Hash mật khẩu với bcrypt (tự động kèm salt ngẫu nhiên)
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(staff.password.encode('utf-8'), salt)
    
    # Lưu vào database
    db_staff[staff.username] = {
        "username": staff.username,
        "hashed_password": hashed_password,
        "role": staff.role
    }
    
    return {"message": f"Đăng ký thành công tài khoản với quyền: {staff.role}"}


@app.post("/api/v1/medical/login", summary="Đăng nhập hệ thống Y tế")
def login(staff: LoginRequest):
    user = db_staff.get(staff.username)
    
    # Lỗi chung chung để chống dò quét tài khoản
    error_msg = "Thông tin đăng nhập không chính xác."
    
    if not user:
        raise HTTPException(status_code=401, detail=error_msg)
        
    if not bcrypt.checkpw(staff.password.encode('utf-8'), user["hashed_password"]):
        raise HTTPException(status_code=401, detail=error_msg)
        
    # Tạo JWT nếu đăng nhập hợp lệ
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "iat": now.timestamp(),
        "exp": (now + datetime.timedelta(minutes=20)).timestamp() # Hết hạn sau 20 phút
    }
    
    token = jwt.encode(payload, MEDCARE_SECRET_KEY, algorithm=ALGORITHM)
    
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user["role"],
        "expires_in_minutes": 20
    }



@app.post("/api/v1/prescriptions", summary="Tạo đơn thuốc (Chỉ Bác sĩ)")
def create_prescription(current_user: dict = Depends(get_current_user)):
    # Phân quyền: Kiểm tra role
    if current_user.get("role") != "doctor":
        raise HTTPException(status_code=403, detail="Không đủ quyền hạn. Chỉ bác sĩ mới được phép ký đơn thuốc.")
    
    return {
        "message": "Đơn thuốc điện tử đã được ký và tạo thành công.",
        "doctor_name": current_user.get("sub")
    }


@app.get("/api/v1/prescriptions/view", summary="Xem đơn thuốc (Bác sĩ & Dược sĩ)")
def view_prescription(current_user: dict = Depends(get_current_user)):
    # Bác sĩ hoặc Dược sĩ đều xem được, miễn là có token hợp lệ
    return {
        "message": "Truy xuất danh sách đơn thuốc thành công.",
        "accessed_by": current_user.get("sub"),
        "role": current_user.get("role"),
        "data": ["Đơn thuốc A", "Đơn thuốc B"]
    }