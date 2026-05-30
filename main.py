from fastapi import FastAPI, Request, Form, status, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

app = FastAPI()

@app.middleware("http")
async def simulate_l6_headers(request: Request, call_next):
    response = await call_next(request)
    test_mode = request.query_params.get("test", "")

    # L6 demo switches are explicit so baseline scans stay clean.
    if test_mode == "l6_csp_weaken":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://malicious-cdn.xyz; "
            "style-src 'self' 'unsafe-inline';"
        )

    if test_mode == "l6_hsts_strip" and "Strict-Transport-Security" in response.headers:
        del response.headers["Strict-Transport-Security"]

    return response

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# Templates
templates = Jinja2Templates(directory="templates")

# Routes
@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=status.HTTP_204_NO_CONTENT)

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={"user": None})

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")

@app.post("/login")
async def login(username: str = Form(...), password: str = Form(...)):
    # Mock login success for static testing
    return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)

@app.get("/signup", response_class=HTMLResponse)
async def signup_page(request: Request):
    return templates.TemplateResponse(request=request, name="signup.html")

@app.post("/signup")
async def signup(full_name: str = Form(...), email: str = Form(...), password: str = Form(...)):
    # Mock signup success for static testing
    return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

@app.get("/about", response_class=HTMLResponse)
async def about(request: Request):
    return templates.TemplateResponse(request=request, name="about.html")

@app.get("/contact", response_class=HTMLResponse)
async def contact(request: Request):
    return templates.TemplateResponse(request=request, name="contact.html")

@app.post("/contact")
async def contact_submit(name: str = Form(...), email: str = Form(...), message: str = Form(...)):
    return RedirectResponse(url="/contact?success=true", status_code=status.HTTP_302_FOUND)

@app.get("/payment", response_class=HTMLResponse)
async def payment_page(request: Request, success: bool = False):
    return templates.TemplateResponse(request=request, name="payment.html", context={"success": success})

@app.post("/payment")
async def payment_submit(
    name: str = Form(...), 
    card_number: str = Form(...), 
    expiry: str = Form(...), 
    cvv: str = Form(...)
):
    # Mock payment success for static testing
    return RedirectResponse(url="/payment?success=true", status_code=status.HTTP_302_FOUND)

@app.get("/logout")
async def logout():
    return RedirectResponse(url="/")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9111)
